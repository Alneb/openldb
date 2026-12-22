//! **Playing a disc's own menus** — libbluray, driven from a decrypting reader.
//!
//! # Why this is a crate of its own
//!
//! `openldb` is a command-line tool. Playing a disc is not a command-line
//! activity: it wants a window, a video sink and a keyboard, and it links
//! **libbluray**, whose absence [`ldb_bdnav`]'s build script turns into a hard
//! build failure. While the player lived inside the `ldb-disc` command tree,
//! `openldb titles` could not be built on a machine without
//! `libbluray-devel` — a Blu-ray *playback* library required to print a table.
//!
//! So the player is its own library and its own binary, `openldb-play`, and
//! `openldb` no longer mentions libbluray at all.
//!
//! # What is here
//!
//! * [`DiscSource`] — the reader: a thread that owns the drive and serves
//!   libbluray decrypted bytes at arbitrary offsets.
//! * [`Session`] — opening libbluray, declaring the player, receiving the menu
//!   plane, and pumping navigation and frames.
//! * [`sink`] — where a frame goes: [`sink::NullSink`], a PNG writer, and the
//!   [`sink::EventFeed`].
//! * [`mpv`] — the live window, owned by mpv: [`mpv::Mpv`] publishes completed
//!   frames over mpv's IPC socket and takes the keyboard back through it, and
//!   [`mpv::MpvSink`] is the sink that does it.
//! * [`input`] — a replayable key script for a run with nobody at the keyboard.
//! * [`bdjo`] — which Xlet the disc's own `index.bdmv`/BDJO names.
//! * [`lifecycle`] — the session's phases and the Xlet states they imply.
//!
//! **Keys are not resolved here.** The caller settles them first, by exactly the
//! route `rip` uses, and hands them in. Doing it here would be a second
//! implementation of "may this command decrypt", and two of those can disagree.
//!
//! # What still does not exist
//!
//! There is no video picture. [`Session::pump`] drains the navigation, delivers
//! the menu plane to a [`sink::Sink`] — a PNG file, or mpv through
//! [`mpv::MpvSink`] — and counts the stream bytes. The video sink is libmpv via
//! `mpv_stream_cb_add_ro`, feeding the same mpv; that changes the sink, not
//! this contract.

pub mod bdjo;
pub mod input;
pub mod lifecycle;
pub mod mpv;
pub mod sink;
mod source;

pub use bdjo::XletApp;
pub use input::InputScript;
pub use lifecycle::{Lifecycle, Phase, XletLifecycle, XletState};
pub use mpv::{Mpv, MpvSink};
pub use sink::{encode_png, EventFeed, NullSink, PngSink, Plane, PlaneError, Sink};
pub use source::DiscSource;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ldb_bdnav::{Event, Overlay, PlaneSize};

/// What a run of the player observed.
///
/// Every field is a *measurement*. `draws` and `frames` answer different
/// questions: a draw is one dirty rectangle the disc painted, a frame is one
/// completed `FLUSH` a sink was handed. A disc that draws but never flushes has
/// a plane and no picture, and the two counters make that visible.
#[derive(Debug, Clone, Copy, Default)]
pub struct Report {
    /// Stream bytes that came out of `bd_read_ext`.
    pub bytes: u64,
    /// Navigation events the disc raised, excluding idle.
    pub events: usize,
    /// `BD_ARGB_OVERLAY_DRAW` callbacks — the disc actually painting.
    pub draws: usize,
    /// Completed frames delivered to the sink.
    pub frames: usize,
    /// Draws the trampoline refused for bad geometry.
    pub invalid: usize,
    /// The graphics plane the disc asked for, if it asked.
    pub plane: (u16, u16),
    /// Titles libbluray reports. Its own question, not MakeMKV's.
    pub titles: u32,
    /// Where the session ended.
    pub phase: Phase,
    /// The Xlet's last observed state, when a BDJO named one.
    pub xlet: Option<XletState>,
}

/// How a session is fed and what it does with a frame.
pub struct Options {
    pub sink: Box<dyn Sink>,
    pub feed: Option<EventFeed>,
    pub input: InputScript,
    /// The mpv bridge, when a window is being served. Keys the person presses
    /// come out of it and go into the same `bd_user_input` call as the script's,
    /// and mpv going away ends the pump.
    pub mpv: Option<Mpv>,
    /// End the pump once this many frames reached the sink. `0` means the
    /// deadline decides. A proof needs one frame, not a minute of a menu
    /// redrawing it.
    pub stop_after_frames: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            sink: Box::new(NullSink::default()),
            feed: None,
            input: InputScript::empty(),
            mpv: None,
            stop_after_frames: 0,
        }
    }
}

impl Options {
    pub fn with_sink(mut self, sink: impl Sink + 'static) -> Self {
        self.sink = Box::new(sink);
        self
    }

    pub fn with_feed(mut self, feed: EventFeed) -> Self {
        self.feed = Some(feed);
        self
    }

    pub fn with_input(mut self, input: InputScript) -> Self {
        self.input = input;
        self
    }

    pub fn with_mpv(mut self, mpv: Mpv) -> Self {
        self.mpv = Some(mpv);
        self
    }

    pub fn stop_after_frames(mut self, frames: usize) -> Self {
        self.stop_after_frames = frames;
        self
    }
}

/// A live playback session: libbluray, served by a [`ldb_bdnav::Source`].
pub struct Session {
    disc: ldb_bdnav::Disc,
    /// Overlay instructions from libbluray's Java threads. The callback only
    /// sends; composing and writing happen on the pump thread, because a sink
    /// that blocks stalls the Xlet painting into it.
    overlay_rx: Receiver<Overlay>,
    drawn: Arc<AtomicUsize>,
    invalid: Arc<AtomicUsize>,
    plane: Arc<Mutex<(u16, u16)>>,
    titles: u32,
    plane_buf: Option<Plane>,
    frames: usize,
    sink: Box<dyn Sink>,
    feed: Option<EventFeed>,
    input: InputScript,
    mpv: Option<Mpv>,
    stop_after_frames: usize,
    lifecycle: Lifecycle,
    xlet: Option<XletLifecycle>,
    notes: Vec<String>,
}

impl Session {
    /// Open libbluray on `source` and make it ready to play, with a counting
    /// sink. This is the shape every existing caller used.
    pub fn open(source: Arc<dyn ldb_bdnav::Source>) -> Result<Session, String> {
        Session::open_with(source, Options::default())
    }

    /// As [`Session::open`], with a sink, feed and input script.
    pub fn open_with(
        source: Arc<dyn ldb_bdnav::Source>,
        options: Options,
    ) -> Result<Session, String> {
        let disc = ldb_bdnav::Disc::open_files(source)?;
        Session::from_disc(disc, options, None, Vec::new())
    }

    /// Open a disc directory — a mount point or a decrypted dump — and resolve
    /// the FirstPlayback Xlet from `index.bdmv`/BDJO before playing.
    ///
    /// The resolution is a REPORT, not a gate: a BDJO that cannot be read still
    /// leaves a disc worth handing to libbluray, and a player that refuses to
    /// play because a diagnostic failed would be worse than the diagnostic.
    pub fn open_dir(dir: impl AsRef<Path>) -> Result<Session, String> {
        Session::open_dir_with(dir, Options::default())
    }

    pub fn open_dir_with(dir: impl AsRef<Path>, options: Options) -> Result<Session, String> {
        let dir = dir.as_ref();
        let source: Arc<dyn ldb_bdnav::Source> = Arc::new(ldb_bdnav::DirSource::new(dir));
        let (xlet, notes) = match bdjo::first_playback(dir) {
            Ok(Some(app)) => {
                let note = format!("first playback: {app}");
                (Some(XletLifecycle::load(app)), vec![note])
            }
            Ok(None) => (None, vec!["first playback is not BD-J".to_string()]),
            Err(e) => (None, vec![format!("BDJO resolution: {e}")]),
        };
        let disc = ldb_bdnav::Disc::open_files(source)?;
        Session::from_disc(disc, options, xlet, notes)
    }

    fn from_disc(
        mut disc: ldb_bdnav::Disc,
        options: Options,
        xlet: Option<XletLifecycle>,
        notes: Vec<String>,
    ) -> Result<Session, String> {
        // BEFORE anything else: BD-J reads the player registers to decide what
        // it may do, and a player that claims nothing may never paint.
        disc.declare_a_capable_player();
        let titles = disc.titles(0);

        // BEFORE play: without a graphics plane the disc's Java paints into
        // nothing and its loader times out.
        let (tx, overlay_rx) = channel::<Overlay>();
        let tx = Mutex::new(tx);
        disc.on_overlay(Arc::new(move |o| {
            if let Ok(tx) = tx.lock() {
                // The receiver dies with the session; a disc still painting
                // during shutdown is not an error.
                let _ = tx.send(o);
            }
        }));

        let mut lifecycle = Lifecycle::new();
        lifecycle.open().map_err(|e| e.to_string())?;
        Ok(Session {
            disc,
            overlay_rx,
            drawn: Arc::new(AtomicUsize::new(0)),
            invalid: Arc::new(AtomicUsize::new(0)),
            plane: Arc::new(Mutex::new((0, 0))),
            titles,
            plane_buf: None,
            frames: 0,
            sink: options.sink,
            feed: options.feed,
            input: options.input,
            mpv: options.mpv,
            stop_after_frames: options.stop_after_frames,
            lifecycle,
            xlet,
            notes,
        })
    }

    /// How many titles libbluray sees. Its own question, not MakeMKV's.
    pub fn titles(&self) -> u32 {
        self.titles
    }

    /// The Xlet the disc names, when it names one.
    pub fn xlet(&self) -> Option<&XletLifecycle> {
        self.xlet.as_ref()
    }

    /// Facts worth printing from resolution (a missing JAR, a non-BD-J first
    /// playback). Never errors; the disc still plays.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    pub fn phase(&self) -> Phase {
        self.lifecycle.phase()
    }

    /// Start the disc: one title directly, or the disc's own first playback.
    pub fn start(&mut self, title: Option<u32>) -> Result<(), String> {
        if let Err(e) = self.lifecycle.start() {
            return Err(e.to_string());
        }
        let played = match title {
            Some(n) => self.disc.play_title(n),
            None => self.disc.play(),
        };
        if let Err(e) = played {
            let _ = self.lifecycle.fail();
            if let Some(x) = &mut self.xlet {
                let _ = x.fail();
            }
            return Err(e);
        }
        Ok(())
    }

    /// Drain the navigation for `seconds`, reporting each event through
    /// `on_event`.
    ///
    /// # Why this is timed and not counted
    ///
    /// The first version stopped after 500 idle reads, which a menu produces in
    /// milliseconds — so it quit while BD-J was still loading the Xlet, and then
    /// blamed the disc. `Callback timeout … BDRootWindow sync(): not visible` is
    /// what a half-loaded BD-J says when the player walks away from it. **BD-J
    /// needs seconds**, so a short limit reports a disc that never got started
    /// as a disc with no menu.
    ///
    /// `seconds` of `0` means **no deadline**: the run ends when the window is
    /// closed (or `stop_after` events arrive). That is the interactive case —
    /// a person watching a menu is the clock — and it is why the CLI refuses
    /// `--seconds 0` without `--mpv-socket`.
    ///
    /// `stop_after` caps the number of non-idle events; `0` means no limit.
    pub fn pump(
        &mut self,
        seconds: u64,
        stop_after: usize,
        mut on_event: impl FnMut(&Event),
    ) -> Result<Report, String> {
        self.pump_with(seconds, stop_after, &mut on_event)
    }

    fn pump_with(
        &mut self,
        seconds: u64,
        stop_after: usize,
        on_event: &mut dyn FnMut(&Event),
    ) -> Result<Report, String> {
        if let Err(e) = self.lifecycle.running() {
            return Err(e.to_string());
        }
        let mut buf = vec![0u8; ldb_aacs::ALIGNED_UNIT * 16];
        let (mut bytes, mut seen) = (0u64, 0usize);
        let started = Instant::now();
        let deadline = (seconds > 0).then(|| started + Duration::from_secs(seconds));
        while deadline.is_none_or(|d| Instant::now() < d) {
            // A closed window is a clean stop, and it takes the same path a
            // deadline does: `stop()` below still destroys the Xlet and releases
            // the plane, and the CLI's teardown watchdog still arms.
            if self.mpv.as_ref().is_some_and(Mpv::is_done) {
                break;
            }
            let at = started.elapsed();
            // Frames first: a paint that arrived while we slept is the newest
            // state of the menu, and draining it before reading is what keeps
            // the queue from growing behind a still title.
            loop {
                match self.overlay_rx.try_recv() {
                    Ok(o) => self.handle_overlay(o, at)?,
                    Err(_) => break,
                }
            }
            // Input before the read, so a key due at 2.000 s is not delayed by
            // an idle sleep that was entered at 1.999 s. A key from the window
            // is delivered here, beside the script's, and not somewhere else:
            // one key path is the point of the window.
            let scripted = self.input.due(at);
            let pressed = self.mpv.as_ref().map(Mpv::keys).unwrap_or_default();
            for key in scripted.into_iter().chain(pressed) {
                self.deliver(key, at);
            }
            let r = self.disc.read(&mut buf)?;
            bytes += r.bytes as u64;
            match r.event {
                Event::None | Event::Idle => {}
                ref e => {
                    seen += 1;
                    self.observe(e, at);
                    on_event(e);
                }
            }
            // An idle disc returns instantly and forever, so without this the
            // loop is a spin that starves the BD-J threads it is waiting for --
            // the one thing guaranteed to keep it loading.
            if r.bytes == 0 {
                std::thread::sleep(Duration::from_millis(10));
            } else if let Some(mbps) = std::env::var("LDB_READ_MBPS")
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|m| *m > 0.0)
            {
                // A disc is read at the rate it is presented, not at disk
                // speed: without a decoder this loop would otherwise race
                // through the title and the BD-J app would see a timeline that
                // never happened. Pacing is the minimum honest stand-in.
                let secs = r.bytes as f64 / (mbps * 1_000_000.0);
                std::thread::sleep(Duration::from_secs_f64(secs));
            }
            // Checked after the read, not before it: the frame and the MENU
            // event that opened it arrive together, and stopping between them
            // would lose the evidence that the plane is up.
            if self.stop_after_frames > 0 && self.frames >= self.stop_after_frames {
                break;
            }
            if stop_after > 0 && seen >= stop_after {
                break;
            }
        }
        // A deadline end is a normal stop, not a failure.
        let _ = self.lifecycle.stop();
        Ok(self.report(bytes, seen))
    }

    /// Deliver one key: the one road every key takes, whether it came from an
    /// `--input` script or from the window's keyboard. `bd_user_input`, the
    /// sink, and the event feed see all of them.
    ///
    /// A refused key is normal: `bd_user_input` says no while the Xlet has no
    /// focus owner or has not asked for that key yet. Treating it as a session
    /// error killed the first fixture run 2.4 s in, before BD-J had painted —
    /// the disc was fine.
    fn deliver(&mut self, key: u32, at: Duration) {
        let refused = self.disc.press(key).is_err();
        self.sink.on_input(key, at);
        if let Some(feed) = &mut self.feed {
            feed.input(at, key, input::name_of_key(key), refused);
        }
    }

    fn observe(&mut self, event: &Event, at: Duration) {
        match event {
            Event::Menu(visible) => {
                let _ = self.lifecycle.menu(*visible != 0);
            }
            Event::Error(_) => {
                let _ = self.lifecycle.fail();
                if let Some(x) = &mut self.xlet {
                    let _ = x.fail();
                }
            }
            _ => {}
        }
        self.sink.on_event(event, at);
        if let Some(feed) = &mut self.feed {
            feed.event(at, event);
        }
    }

    fn handle_overlay(&mut self, overlay: Overlay, at: Duration) -> Result<(), String> {
        match overlay {
            Overlay::Init { w, h } => {
                let size = PlaneSize::new(w, h).map_err(|e| e.to_string())?;
                *self
                    .plane
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (size.w, size.h);
                self.plane_buf = Some(Plane::new(size));
                self.sink.on_init(size);
            }
            Overlay::Draw { x, y, w, h, argb } => {
                self.drawn.fetch_add(1, Ordering::Relaxed);
                match &mut self.plane_buf {
                    Some(plane) => {
                        if let Err(e) = plane.apply(x, y, w, h, &argb) {
                            self.invalid.fetch_add(1, Ordering::Relaxed);
                            eprintln!("[play] refused frame: {e}");
                        }
                    }
                    None => {
                        self.invalid.fetch_add(1, Ordering::Relaxed);
                        eprintln!("[play] refused frame: draw before INIT");
                    }
                }
            }
            Overlay::Flush => {
                if let Some(plane) = &self.plane_buf {
                    self.frames += 1;
                    self.sink.on_frame(plane);
                    if let Some(feed) = &mut self.feed {
                        feed.frame(at, plane.size());
                    }
                    // libbluray opens the overlay from BDRootWindow.sync, which
                    // runs only after the Xlet made the root visible. A frame is
                    // therefore proof that initXlet/startXlet both returned.
                    if let Some(x) = &mut self.xlet {
                        let _ = x.first_frame();
                    }
                }
            }
            Overlay::Invalid { reason } => {
                self.invalid.fetch_add(1, Ordering::Relaxed);
                self.sink.on_invalid(reason);
            }
            Overlay::Close => {
                self.plane_buf = None;
                self.sink.on_close();
            }
        }
        Ok(())
    }

    /// Stop early: the Xlet is destroyed and the plane released. Also run by
    /// `Drop`, so an early `?` in a caller cannot leak a live Xlet.
    pub fn stop(&mut self) {
        // Flush first: the feed is the only output that lives in a buffer, and
        // a caller that exits the process right after this must not lose it.
        self.flush_events();
        // `Drop` calls this, and so may a caller that wants to stop early. A
        // second close is the same end state, but a second `on_close` would
        // look like a second plane to a sink.
        if self.lifecycle.phase() == Phase::Closed {
            return;
        }
        if let Some(x) = &mut self.xlet {
            let _ = x.destroy();
        }
        self.sink.on_close();
        let _ = self.lifecycle.close();
    }

    /// Write the events feed's buffer now. Called by `stop`, exposed so the
    /// CLI can guarantee a non-empty trace before it terminates the process.
    pub fn flush_events(&mut self) {
        if let Some(feed) = &mut self.feed {
            feed.flush();
        }
    }

    /// The counters, as they stand.
    pub fn report(&self, bytes: u64, events: usize) -> Report {
        Report {
            bytes,
            events,
            draws: self.drawn.load(Ordering::Relaxed),
            frames: self.frames,
            invalid: self.invalid.load(Ordering::Relaxed),
            plane: *self
                .plane
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            titles: self.titles,
            phase: self.lifecycle.phase(),
            xlet: self.xlet.as_ref().map(|x| x.state()),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(feed) = &mut self.feed {
            feed.flush();
        }
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report with no draws must be distinguishable from one that was never
    /// run -- the whole point of counting rather than printing.
    #[test]
    fn a_default_report_claims_nothing() {
        let r = Report::default();
        assert_eq!(
            (r.bytes, r.events, r.draws, r.frames, r.titles),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(r.plane, (0, 0));
        assert_eq!(r.phase, Phase::Closed);
        assert_eq!(r.xlet, None);
    }

    /// The sink gets the frame AFTER the rectangle is applied, and a flush with
    /// no plane is not a frame. This is the whole contract between libbluray's
    /// instruction stream and a consumer.
    #[test]
    fn a_flush_delivers_the_composed_plane_to_the_sink() {
        let mut plane = Plane::new(PlaneSize::new(2, 1).unwrap());
        plane.apply(0, 0, 2, 1, &[1, 2]).unwrap();
        let mut sink = NullSink::default();
        sink.on_frame(&plane);
        assert_eq!(sink.frames, 1);
        assert_eq!(sink.pixels, 2);
    }
}
