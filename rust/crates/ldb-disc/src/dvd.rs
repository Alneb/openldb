//! The DVD as a **whole**: its titles, and how to read the bytes of one.
//!
//! [`crate::ifo`] parses the tables; this turns them into the same shape the
//! Blu-ray side already speaks — a numbered list of titles with durations, and
//! a way to stream one out — so `titles` and `rip` mean the same thing on both
//! kinds of disc.
//!
//! # The one addressing rule
//!
//! A cell's sector numbers are relative to the **concatenation** of the title
//! set's `VTS_nn_1.VOB` … `VTS_nn_9.VOB`, in order, treated as one flat array
//! of 2048-byte sectors. [`TitleVobs`] is that array. Nothing here ever needs a
//! disc LBA, which is why the same code reads a pressed disc and a `VIDEO_TS`
//! directory copied off one.

use crate::ifo::{Cell, Pgc, TitleEntry, Vts, SECTOR};
use ldb_udf::{SectorSource, UdfVolume};

/// One title, resolved end to end: the disc's title number, the chain it
/// plays, and the sectors that chain names.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DvdTitle {
    pub title: u16,
    pub title_set: u8,
    pub title_in_set: u8,
    pub angles: u8,
    pub chapters: u16,
    pub duration_ms: u64,
    pub duration: String,
    pub audio_streams: u8,
    pub subpicture_streams: u8,
    /// Sectors in the default angle — what a rip would write.
    pub sectors: u64,
    pub bytes: u64,
    pub cells: Vec<Cell>,
    /// The output tracks this title's OWN tables declare -- video, then each
    /// audio and sub-picture slot the chain plays, with its language and the
    /// substream id it rides on.
    ///
    /// Built here, at survey time, because it needs BOTH the title set's
    /// attribute table and this chain's control words, and the survey is the
    /// only place that holds the two together. A rip re-reading the IFO to
    /// recover it would be a second implementation of the same join.
    pub tracks: Vec<crate::rip::OutTrack>,
    /// Set when the title's tables did not resolve; the title is still listed,
    /// because a disc with one broken entry is not a broken disc.
    pub unresolved: Option<String>,
}

/// Everything the navigation tables say about a DVD.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DvdSurvey {
    pub provider: String,
    pub specification_version: u8,
    pub title_sets: u16,
    pub titles: Vec<DvdTitle>,
}

impl DvdSurvey {
    /// The title a rip would pick by default: the longest one.
    ///
    /// Same rule as the Blu-ray side. It is right on essentially every disc,
    /// and where it is wrong the full list is printed beside it so the user can
    /// see what was passed over.
    pub fn feature(&self) -> Option<&DvdTitle> {
        self.titles
            .iter()
            .filter(|t| t.unresolved.is_none())
            .max_by_key(|t| t.duration_ms)
    }

    pub fn get(&self, title: u16) -> Option<&DvdTitle> {
        self.titles.iter().find(|t| t.title == title)
    }
}

fn build_title(entry: TitleEntry, vts: Option<&Vts>) -> DvdTitle {
    let mut t = DvdTitle {
        title: entry.title,
        title_set: entry.title_set,
        title_in_set: entry.title_in_set,
        angles: entry.angles,
        chapters: entry.chapters,
        duration_ms: 0,
        duration: "--:--:--".into(),
        audio_streams: 0,
        subpicture_streams: 0,
        sectors: 0,
        bytes: 0,
        cells: Vec::new(),
        tracks: Vec::new(),
        unresolved: None,
    };
    let Some(vts) = vts else {
        t.unresolved = Some(format!(
            "VTS_{:02}_0.IFO is missing or unreadable",
            entry.title_set
        ));
        return t;
    };
    let Some(pgc) = vts.pgc_for_title(entry.title_in_set) else {
        t.unresolved = Some(format!(
            "title {} of title set {} resolves to no program chain",
            entry.title_in_set, entry.title_set
        ));
        return t;
    };
    fill_from_pgc(&mut t, pgc);
    t.tracks = crate::rip::dvd_tracks(
        &vts.audio_attrs,
        &vts.subp_attrs,
        &pgc.audio_slots,
        &pgc.subpicture_slots,
    );
    t
}

fn fill_from_pgc(t: &mut DvdTitle, pgc: &Pgc) {
    t.duration_ms = pgc.duration.millis();
    t.duration = pgc.duration.hms();
    t.audio_streams = pgc.audio_streams;
    t.subpicture_streams = pgc.subpicture_streams;
    t.cells = pgc.cells.clone();
    t.sectors = pgc.sectors();
    t.bytes = t.sectors * SECTOR as u64;
}

/// Read every navigation table and resolve every title.
///
/// Each `VTS_nn_0.IFO` is read **once** and reused across the titles that live
/// in it: a disc with 40 titles in one title set would otherwise read and
/// re-parse the same 75 KB forty times, over a drive.
pub fn survey<S: SectorSource>(vol: &mut UdfVolume<S>) -> Option<DvdSurvey> {
    let vmg = crate::ifo::read_vmg(vol)?;
    let mut sets: std::collections::BTreeMap<u8, Option<Vts>> = std::collections::BTreeMap::new();
    let mut titles = Vec::with_capacity(vmg.titles.len());
    for entry in &vmg.titles {
        let vts = sets
            .entry(entry.title_set)
            .or_insert_with(|| crate::ifo::read_vts(vol, entry.title_set));
        titles.push(build_title(*entry, vts.as_ref()));
    }
    Some(DvdSurvey {
        provider: vmg.provider,
        specification_version: vmg.specification_version,
        title_sets: vmg.title_sets,
        titles,
    })
}

/// Is there a DVD-Video structure on this volume at all?
pub fn is_dvd_video<S: SectorSource>(vol: &mut UdfVolume<S>) -> bool {
    vol.resolve("/VIDEO_TS/VIDEO_TS.IFO").is_ok()
}

/// The title set's VOBs as one flat, sector-addressed array.
///
/// Built once per rip and consulted per cell. Holding the file *entries* rather
/// than re-resolving paths matters on a drive: resolving a path walks the
/// directory, and a title with 200 cells would otherwise walk it 200 times.
pub struct TitleVobs {
    /// `(path, first sector of this file within the concatenation, sectors)`.
    parts: Vec<(String, u64, u64)>,
    total: u64,
}

impl TitleVobs {
    /// Locate `VTS_nn_1.VOB` … `VTS_nn_9.VOB`, in order, stopping at the first
    /// gap.
    ///
    /// The numbering is contiguous by specification, so a gap means the disc is
    /// damaged or the copy is partial; continuing past it would silently shift
    /// every later cell to the wrong sectors, which is far worse than a short
    /// rip that says so.
    pub fn open<S: SectorSource>(vol: &mut UdfVolume<S>, title_set: u8) -> Self {
        let mut parts = Vec::new();
        let mut at = 0u64;
        for n in 1..=9u8 {
            let path = format!("/VIDEO_TS/VTS_{title_set:02}_{n}.VOB");
            let Ok(entry) = vol.resolve(&path) else { break };
            let sectors = entry.information_length.div_ceil(SECTOR as u64);
            parts.push((path, at, sectors));
            at += sectors;
        }
        TitleVobs { parts, total: at }
    }

    pub fn sectors(&self) -> u64 {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// The files it spans, for the report.
    pub fn files(&self) -> Vec<String> {
        self.parts.iter().map(|(p, _, _)| p.clone()).collect()
    }

    /// Read `count` sectors starting at `from`, crossing file boundaries.
    ///
    /// A read that runs past the end of the concatenation returns what exists
    /// and no more; the caller reports the shortfall, because on a disc the
    /// cause is usually one unreadable cell rather than a wrong sector map.
    pub fn read<S: SectorSource>(
        &self,
        vol: &mut UdfVolume<S>,
        from: u64,
        count: u64,
    ) -> Result<Vec<u8>, ldb_udf::UdfError> {
        let mut out = Vec::with_capacity((count as usize) * SECTOR);
        let mut want = count;
        let mut at = from;
        while want > 0 {
            let Some((path, start, len)) =
                self.parts.iter().find(|(_, s, l)| at >= *s && at < s + l)
            else {
                break;
            };
            let within = at - start;
            let take = want.min(len - within);
            let entry = vol.resolve(path)?;
            let chunk =
                vol.read_entry_data(&entry, within * SECTOR as u64, Some(take * SECTOR as u64))?;
            // Whole sectors only: a trailing partial sector would leave the
            // caller unable to advance by sectors (and it once spun forever).
            let got = (chunk.len() / SECTOR) as u64;
            if got == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..got as usize * SECTOR]);
            at += got;
            want -= got;
        }
        Ok(out)
    }
}
