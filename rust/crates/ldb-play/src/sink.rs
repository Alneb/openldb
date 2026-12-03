//! **Where a BD-J picture goes** — the plane, the sinks, and the event feed.
//!
//! # What "a frame" is here
//!
//! libbluray hands a player an instruction stream, not pictures:
//!
//! ```text
//!   INIT  w h            the plane exists at w x h
//!   DRAW  x y w h argb   these pixels changed
//!   FLUSH                the changes up to here are one frame
//!   CLOSE                the plane is gone
//! ```
//!
//! [`Plane`] keeps the persistent surface and applies each `DRAW`; a `FLUSH`
//! turns it into one frame for a [`Sink`]. Doing the composition here and not in
//! the callback matters: the callback runs on the disc's own Java thread, and a
//! sink that writes a PNG from there stalls the Xlet that is painting.
//!
//! # Why the geometry is checked twice
//!
//! [`ldb_bdnav`] refuses a `DRAW` whose stride is smaller than its width and
//! copies only `w` pixels per row, which is what makes the unsafe slice sound.
//! This module then checks the region against the plane before copying, because
//! a rectangle that fits the C buffer can still be outside the announced plane
//! after a title change. Neither check is redundant: one protects the C read,
//! the other protects the frame.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ldb_bdnav::{Event, GeometryError, PlaneSize};

/// A copied rectangle that cannot be applied to the plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaneError {
    /// The region is not fully inside the plane.
    Outside {
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        plane: PlaneSize,
    },
    /// The trampoline copied a different number of pixels than `w * h` states.
    /// A sink cannot place the rest of the rows, so this is an error and not a
    /// best-effort copy.
    PixelCount { expected: usize, got: usize },
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlaneError::Outside { x, y, w, h, plane } => write!(
                f,
                "frame region {w}x{h} at ({x},{y}) leaves the {}x{} plane",
                plane.w, plane.h
            ),
            PlaneError::PixelCount { expected, got } => write!(
                f,
                "frame region carries {got} pixel(s), but w*h says {expected}"
            ),
        }
    }
}

impl std::error::Error for PlaneError {}

/// The menu surface the disc paints into.
#[derive(Clone, Debug)]
pub struct Plane {
    size: PlaneSize,
    argb: Vec<u32>,
}

impl Plane {
    /// A black plane of `size`. `PlaneSize` is already validated, so there is
    /// no second "is this too large" check here.
    pub fn new(size: PlaneSize) -> Plane {
        Plane {
            size,
            argb: vec![0; usize::from(size.w) * usize::from(size.h)],
        }
    }

    pub fn size(&self) -> PlaneSize {
        self.size
    }

    /// ARGB pixels, row-major, exactly `w * h` of them.
    pub fn argb(&self) -> &[u32] {
        &self.argb
    }

    /// Apply one dirty rectangle. `src` is the packed `w * h` copy the
    /// trampoline made (its rows were already `stride` apart in C).
    pub fn apply(&mut self, x: u16, y: u16, w: u16, h: u16, src: &[u32]) -> Result<(), PlaneError> {
        let want = usize::from(w) * usize::from(h);
        if src.len() != want {
            return Err(PlaneError::PixelCount {
                expected: want,
                got: src.len(),
            });
        }
        if usize::from(x) + usize::from(w) > usize::from(self.size.w)
            || usize::from(y) + usize::from(h) > usize::from(self.size.h)
        {
            return Err(PlaneError::Outside {
                x,
                y,
                w,
                h,
                plane: self.size,
            });
        }
        let width = usize::from(self.size.w);
        for row in 0..usize::from(h) {
            let dst = (usize::from(y) + row) * width + usize::from(x);
            let from = row * usize::from(w);
            self.argb[dst..dst + usize::from(w)].copy_from_slice(&src[from..from + usize::from(w)]);
        }
        Ok(())
    }
}

/// What a player does with a frame. All methods have a default so a sink can
/// implement only the part it cares about.
///
/// Called from [`crate::Session::pump`], never from libbluray's callback
/// thread; that is the whole reason this is a trait and not a closure inside
/// the overlay trampoline.
pub trait Sink: Send {
    fn on_init(&mut self, _plane: PlaneSize) {}
    fn on_frame(&mut self, _plane: &Plane) {}
    fn on_event(&mut self, _event: &Event, _at: Duration) {}
    fn on_input(&mut self, _key: u32, _at: Duration) {}
    fn on_invalid(&mut self, _reason: GeometryError) {}
    fn on_close(&mut self) {}
}

/// A sink that keeps the counters and nothing else — the default, and what a
/// caller who only wants the navigation trace uses.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullSink {
    pub frames: usize,
    pub pixels: u64,
    pub invalid: usize,
}

impl Sink for NullSink {
    fn on_frame(&mut self, plane: &Plane) {
        self.frames += 1;
        self.pixels += plane.argb().len() as u64;
    }
    fn on_invalid(&mut self, _reason: GeometryError) {
        self.invalid += 1;
    }
}

/// Write menu frames as PNG, so a headless run has something a person can look
/// at. RGBA8, no external image crate: a PNG of a rectangle is four chunks and
/// a CRC.
pub struct PngSink {
    dir: PathBuf,
    /// When set, the first frame is this exact path instead of
    /// `<dir>/<prefix>-NNNNN.png`. `--png /tmp/menu.png` means the file the
    /// caller named; `--png /tmp/menu/` means the directory.
    file: Option<PathBuf>,
    prefix: String,
    max_frames: usize,
    written: usize,
}

impl PngSink {
    /// Write the first frame only. A menu redraws constantly; a proof needs one
    /// picture, and a directory with ten thousand files is not a proof.
    pub fn first_frame(dir: impl Into<PathBuf>) -> PngSink {
        PngSink {
            dir: dir.into(),
            file: None,
            prefix: "frame".into(),
            max_frames: 1,
            written: 0,
        }
    }

    /// Write the first frame to exactly `path` (creating its parent directory).
    /// A caller who names a `.png` file gets that file, not a directory named
    /// after it with a frame inside.
    pub fn to_file(path: impl Into<PathBuf>) -> PngSink {
        let file = path.into();
        let dir = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        PngSink {
            dir,
            file: Some(file),
            prefix: "frame".into(),
            max_frames: 1,
            written: 0,
        }
    }

    /// The path frame `index` will be written to, for the CLI to print before
    /// the run rather than after it.
    pub fn path_for(&self, index: usize) -> PathBuf {
        match &self.file {
            Some(file) => file.clone(),
            None => self
                .dir
                .join(format!("{}-{:05}.png", self.prefix, index)),
        }
    }

    /// Write every flushed frame. Bounded by `max` so a long run cannot fill a
    /// disk; `usize::MAX` means all.
    pub fn every_frame(dir: impl Into<PathBuf>, max: usize) -> PngSink {
        PngSink {
            dir: dir.into(),
            file: None,
            prefix: "frame".into(),
            max_frames: max,
            written: 0,
        }
    }

    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn written(&self) -> usize {
        self.written
    }
}

impl Sink for PngSink {
    fn on_frame(&mut self, plane: &Plane) {
        if self.written >= self.max_frames {
            return;
        }
        if let Err(e) = fs::create_dir_all(&self.dir) {
            eprintln!("[png] {}: {e}", self.dir.display());
            return;
        }
        let path = self.path_for(self.written);
        match write_png(&path, plane) {
            Ok(()) => self.written += 1,
            Err(e) => eprintln!("[png] {}: {e}", path.display()),
        }
    }
}

fn write_png(path: &Path, plane: &Plane) -> std::io::Result<()> {
    let bytes = encode_png(plane.size(), plane.argb());
    let mut f = BufWriter::new(File::create(path)?);
    f.write_all(&bytes)?;
    f.flush()
}

/// The smallest correct RGBA8 PNG for an ARGB surface.
pub fn encode_png(size: PlaneSize, argb: &[u32]) -> Vec<u8> {
    debug_assert_eq!(argb.len(), usize::from(size.w) * usize::from(size.h));
    let mut raw = Vec::with_capacity(argb.len() * 4 + usize::from(size.h));
    for row in 0..usize::from(size.h) {
        raw.push(0); // filter type: None
        for &px in &argb[row * usize::from(size.w)..(row + 1) * usize::from(size.w)] {
            // BD-J surfaces are 0xAARRGGBB; PNG color type 6 is R,G,B,A.
            raw.extend_from_slice(&[
                (px >> 16) as u8,
                (px >> 8) as u8,
                px as u8,
                (px >> 24) as u8,
            ]);
        }
    }
    let mut compressed = Vec::new();
    {
        let mut z = flate2::write::ZlibEncoder::new(&mut compressed, flate2::Compression::fast());
        z.write_all(&raw).expect("zlib write to memory");
        z.finish().expect("zlib finish to memory");
    }

    let mut png = Vec::with_capacity(compressed.len() + 64);
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&u32::from(size.w).to_be_bytes());
    ihdr.extend_from_slice(&u32::from(size.h).to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8 bit, RGBA, no interlace
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &compressed);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.finish().to_be_bytes());
}

/// The CRC-32 PNG requires, built from the polynomial rather than trusted to a
/// dependency. A wrong frame CRC makes a decoder reject the file, which is a
/// failure a test can see.
struct Crc(u32);

impl Crc {
    fn new() -> Crc {
        Crc(0xffff_ffff)
    }
    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = CRC_TABLE[((self.0 ^ u32::from(b)) & 0xff) as usize] ^ (self.0 >> 8);
        }
    }
    fn finish(self) -> u32 {
        self.0 ^ 0xffff_ffff
    }
}

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}

/// A line-per-thing trace for a headless run: navigation events, input the
/// player sent, and frames that reached a sink, each with its millisecond.
///
/// JSONL and not prose because the caller is a test or a person with `jq`, and
/// a format nobody parses is a format nobody checks.
pub struct EventFeed {
    out: Box<dyn Write + Send>,
    lines: usize,
}

impl EventFeed {
    pub fn create(path: impl AsRef<Path>) -> std::io::Result<EventFeed> {
        if let Some(parent) = path.as_ref().parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        Ok(EventFeed {
            out: Box::new(BufWriter::new(File::create(path)?)),
            lines: 0,
        })
    }

    pub fn to(out: Box<dyn Write + Send>) -> EventFeed {
        EventFeed { out, lines: 0 }
    }

    pub fn event(&mut self, at: Duration, event: &Event) {
        let extra = match event {
            Event::Other { event, .. } => format!(",\"raw_event\":{event}"),
            _ => String::new(),
        };
        self.line(
            at,
            &format!(
                "{{\"t_ms\":{},\"kind\":\"event\",\"name\":\"{}\",\"code\":{},\"param\":{}{}}}",
                at.as_millis(),
                event.name(),
                event.code(),
                event.param(),
                extra
            ),
        );
    }

    pub fn input(&mut self, at: Duration, key: u32, name: &str, refused: bool) {
        self.line(
            at,
            &format!(
                "{{\"t_ms\":{},\"kind\":\"input\",\"key\":{},\"name\":\"{name}\",\"refused\":{refused}}}",
                at.as_millis(),
                key
            ),
        );
    }

    pub fn frame(&mut self, at: Duration, size: PlaneSize) {
        self.line(
            at,
            &format!(
                "{{\"t_ms\":{},\"kind\":\"frame\",\"w\":{},\"h\":{}}}",
                at.as_millis(),
                size.w,
                size.h
            ),
        );
    }

    fn line(&mut self, _at: Duration, line: &str) {
        if writeln!(self.out, "{line}").is_ok() {
            self.lines += 1;
        }
    }

    pub fn lines_written(&self) -> usize {
        self.lines
    }

    pub fn flush(&mut self) {
        let _ = self.out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn plane(w: u16, h: u16) -> Plane {
        Plane::new(PlaneSize::new(w, h).unwrap())
    }

    #[test]
    fn a_dirty_rectangle_lands_at_its_offset() {
        let mut p = plane(4, 3);
        p.apply(1, 1, 2, 2, &[10, 11, 20, 21]).unwrap();
        assert_eq!(
            p.argb(),
            &[
                0, 0, 0, 0, // row 0
                0, 10, 11, 0, // row 1
                0, 20, 21, 0, // row 2
            ]
        );
    }

    #[test]
    fn a_rectangle_outside_the_plane_is_refused_not_clipped() {
        let mut p = plane(4, 2);
        assert_eq!(
            p.apply(3, 0, 2, 1, &[1, 2]),
            Err(PlaneError::Outside {
                x: 3,
                y: 0,
                w: 2,
                h: 1,
                plane: PlaneSize { w: 4, h: 2 }
            })
        );
        // A partly-outside copy is not applied at all.
        assert!(p.argb().iter().all(|&v| v == 0));
    }

    #[test]
    fn a_short_pixel_buffer_is_an_error() {
        let mut p = plane(2, 2);
        assert_eq!(
            p.apply(0, 0, 2, 2, &[1, 2, 3]),
            Err(PlaneError::PixelCount {
                expected: 4,
                got: 3
            })
        );
    }

    /// The file has to be a real PNG, not a buffer with a PNG signature: decode
    /// the IDAT and check the pixels and the CRCs.
    #[test]
    fn a_written_png_round_trips_its_pixels() {
        let size = PlaneSize::new(2, 2).unwrap();
        let argb = [
            0xff11_2233, // A=ff R=11 G=22 B=33
            0x8044_5566,
            0x0077_8899,
            0xffff_ffff,
        ];
        let png = encode_png(size, &argb);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);

        // Walk the chunks, checking nothing but the structure and the CRCs.
        let mut at = 8;
        let mut idat = Vec::new();
        let mut chunks = Vec::new();
        while at < png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let kind = &png[at + 4..at + 8];
            let data = &png[at + 8..at + 8 + len];
            let want = u32::from_be_bytes(png[at + 8 + len..at + 12 + len].try_into().unwrap());
            let mut crc = Crc::new();
            crc.update(kind);
            crc.update(data);
            assert_eq!(crc.finish(), want, "bad CRC on {:?}", kind);
            if kind == b"IDAT" {
                idat.extend_from_slice(data);
            }
            chunks.push(String::from_utf8_lossy(kind).into_owned());
            at += 12 + len;
        }
        assert_eq!(chunks, ["IHDR", "IDAT", "IEND"]);

        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(&idat[..])
            .read_to_end(&mut raw)
            .unwrap();
        // Two rows, each with a filter byte then RGBA.
        assert_eq!(
            raw,
            vec![
                0, 0x11, 0x22, 0x33, 0xff, 0x44, 0x55, 0x66, 0x80, 0, 0x77, 0x88, 0x99, 0x00, 0xff,
                0xff, 0xff, 0xff,
            ]
        );
    }
}
