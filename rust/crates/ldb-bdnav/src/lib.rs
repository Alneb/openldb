//! **Navigating a Blu-ray the way a player does** — BD-J, HDMV, menus.
//!
//! # Why this wraps libbluray instead of reimplementing it
//!
//! Asked directly: *"can we do a binary that has mpv and libbluray inside and
//! does everything inside to reproduce the menu? or only vlc works with
//! libbluray?"*
//!
//! VLC is not special. libbluray is an ordinary C library; VLC is simply the
//! best-known program that implements the *menu* half of it. Anything may link
//! it — and mpv notably does **not** do menus (it has `bd://` and
//! `--bluray-device` and no menu options at all), which is why this project
//! needs its own navigation loop rather than handing a URL to a player.
//!
//! # The one thing this project adds
//!
//! Also from the user: *"libbluray already does this in some degree, vlc can do
//! it i think, but its not well integrated with anything other than libaacs"*.
//! That is the gap. libbluray gets its decryption from **libaacs**, which cannot
//! open an AACS 2.0 (UHD) disc; this project can. So the interesting call is
//! `bd_open_files`, which lets a caller supply the filesystem — and a filesystem
//! that decrypts is a disc libbluray sees in the clear, with libaacs never
//! loaded. That is [`Disc::open_files`], and it is why this crate exists.
//!
//! [`Disc::open_dir`] comes first because it needs nothing from this project and
//! proves the navigation loop on its own: point it at a decrypted dump and the
//! menus should run. If they do not, no amount of decryption plumbing would have
//! helped, and that is worth knowing before any is written.

pub mod dir_source;
pub mod ffi;
pub mod vfs;

pub use dir_source::DirSource;
pub use vfs::Source;

use std::ffi::CString;
use std::path::Path;

pub use ffi::{event, key};

/// `BLURAY_PLAYER_PROFILE_6_v3_0` from libbluray's `player_settings.h`:
/// `((0x00 << 16) | 0x0300)`.
///
/// PSR31 is not a small ordinal. libbluray's own BD-J `Libbluray` class tests
/// `((psr31 >> 16) & 31) == 0 && (psr31 & 0xffff) >= 768`; setting the register
/// to `6` fails that test and the disc's Xlet is told it has a Profile 1 v1.1
/// player. Verified with `javap -c` on libbluray-j2se-1.4.0.jar.
pub const PLAYER_PROFILE_6_V3_0: u32 = 0x0300;

/// Point libbluray's BD-J at a JVM it can actually use.
///
/// # The failure this prevents
///
/// libbluray's BD-J calls `System.setSecurityManager()`, which Java 18 removed.
/// On a machine whose default JVM is newer, BD-J dies with
///
/// ```text
/// NoSuchMethodException: java.lang.System.implSetSecurityManager
/// bdj.c:782: Failed to initialize BD-J (uncaught exception)
/// ```
///
/// and the disc appears to have no menus at all — a failure that looks like a
/// broken disc, a broken shim or a broken player, and is none of the three.
/// MEASURED here: the same tree that failed under the default JVM ran to
/// first playback under `java-17`.
///
/// So: if `JAVA_HOME` is unset, pick the newest installed JDK that is still 17
/// or older. An explicit `JAVA_HOME` is never overridden — someone who set it
/// meant it.
pub fn use_a_jvm_bdj_supports() -> Option<String> {
    if std::env::var_os("JAVA_HOME").is_some() {
        return None;
    }
    let mut best: Option<(u32, String)> = None;
    for e in std::fs::read_dir("/usr/lib/jvm").ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // `java-17-openjdk`, `java-17-temurin-jdk`, ... — the version is the
        // first number in the name, and a JRE is as good as a JDK here.
        let Some(v) = name
            .split(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if v > 17 || !e.path().join("bin/java").exists() {
            continue;
        }
        if best.as_ref().is_none_or(|(b, _)| v > *b) {
            best = Some((v, e.path().to_string_lossy().into_owned()));
        }
    }
    let (_, path) = best?;
    // SAFETY: called before any thread that could read the environment. The
    // caller does this once, at startup, before libbluray spawns the JVM.
    unsafe { std::env::set_var("JAVA_HOME", &path) };
    Some(path)
}

/// An open disc, navigated as a player navigates it.
///
/// Owns the `BLURAY*` and closes it on drop. Not `Sync`: libbluray's navigation
/// state is a single-threaded machine and sharing it across threads is how a
/// player gets a torn playlist change.
pub struct Disc {
    bd: *mut ffi::BLURAY,
    /// Kept alive for exactly as long as libbluray may call back into it.
    ///
    /// `bd_open_files` stores the raw pointer we hand it and calls through it
    /// from its BD-J threads. If this were dropped at the end of `open_files`
    /// the first menu would read freed memory -- so the box lives here and dies
    /// only after `bd_close` has returned.
    _source: Option<Box<std::sync::Arc<dyn vfs::Source>>>,
    /// Kept alive for as long as libbluray may call it, same as `_source`.
    _overlay: Option<Box<OverlayState>>,
}

/// What the navigation engine said while we were reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// A new title started. `param` is its number.
    Title(u32),
    /// A new playlist started — **the answer this project has been chasing**,
    /// arriving from the disc's own code rather than from a guess about it.
    Playlist(u32),
    Chapter(u32),
    /// The disc is holding a still frame, waiting for a key.
    Still(u32),
    /// Nothing to read and nothing to do: waiting for the person.
    Idle,
    /// The menu became available (`param` non-zero) or went away.
    Menu(u32),
    EndOfTitle,
    /// libbluray wants a key it does not have. Should never happen here.
    Encrypted(u32),
    Error(u32),
    /// The remote keys the disc's own code is interested in
    /// (`BD_EVENT_KEY_INTEREST_TABLE`). A player feeds only these onward.
    KeyInterest(u32),
    /// The user-operation mask changed (`BD_EVENT_UO_MASK_CHANGED`): what the
    /// disc will let the person do right now.
    UoMask(u32),
    /// Something this player does not act on yet, kept whole so it can be seen.
    Other {
        event: u32,
        param: u32,
    },
}

impl Event {
    fn from(e: ffi::BD_EVENT) -> Event {
        match e.event {
            event::NONE => Event::None,
            event::TITLE => Event::Title(e.param),
            event::PLAYLIST => Event::Playlist(e.param),
            event::CHAPTER => Event::Chapter(e.param),
            event::STILL | event::STILL_TIME => Event::Still(e.param),
            event::IDLE => Event::Idle,
            event::MENU | event::POPUP => Event::Menu(e.param),
            event::END_OF_TITLE => Event::EndOfTitle,
            event::ENCRYPTED => Event::Encrypted(e.param),
            event::ERROR | event::READ_ERROR => Event::Error(e.param),
            event::KEY_INTEREST_TABLE => Event::KeyInterest(e.param),
            event::UO_MASK_CHANGED => Event::UoMask(e.param),
            other => Event::Other {
                event: other,
                param: e.param,
            },
        }
    }

    /// The libbluray event number, for a trace that can be compared with
    /// `bluray.h` and with libbluray's own log.
    pub fn code(&self) -> u32 {
        match self {
            Event::None => event::NONE,
            Event::Title(_) => event::TITLE,
            Event::Playlist(_) => event::PLAYLIST,
            Event::Chapter(_) => event::CHAPTER,
            Event::Still(_) => event::STILL,
            Event::Idle => event::IDLE,
            Event::Menu(_) => event::MENU,
            Event::EndOfTitle => event::END_OF_TITLE,
            Event::Encrypted(_) => event::ENCRYPTED,
            Event::Error(_) => event::ERROR,
            Event::KeyInterest(_) => event::KEY_INTEREST_TABLE,
            Event::UoMask(_) => event::UO_MASK_CHANGED,
            Event::Other { event, .. } => *event,
        }
    }

    pub fn param(&self) -> u32 {
        match self {
            Event::None | Event::Idle | Event::EndOfTitle => 0,
            Event::Title(p)
            | Event::Playlist(p)
            | Event::Chapter(p)
            | Event::Still(p)
            | Event::Menu(p)
            | Event::Encrypted(p)
            | Event::Error(p)
            | Event::KeyInterest(p)
            | Event::UoMask(p) => *p,
            Event::Other { param, .. } => *param,
        }
    }

    /// A stable name for traces and JSONL. Never `Debug`'s shape: the syntax
    /// of a `Debug` impl is not a contract, and a feed is read by tools.
    pub fn name(&self) -> &'static str {
        match self {
            Event::None => "none",
            Event::Title(_) => "title",
            Event::Playlist(_) => "playlist",
            Event::Chapter(_) => "chapter",
            Event::Still(_) => "still",
            Event::Idle => "idle",
            Event::Menu(_) => "menu",
            Event::EndOfTitle => "end_of_title",
            Event::Encrypted(_) => "encrypted",
            Event::Error(_) => "error",
            Event::KeyInterest(_) => "key_interest",
            Event::UoMask(_) => "uo_mask",
            Event::Other { .. } => "other",
        }
    }
}

/// One instruction for the menu graphics plane.
///
/// # Why registering a handler is not optional
///
/// MEASURED on the live disc: with no ARGB handler, BD-J starts, runs, and then
/// its loader dies with
///
/// ```text
/// org.videolan.BDJActionQueue: ERROR: Callback timeout ...
/// java.awt.BDRootWindow: ERROR: sync(): not visible
/// ```
///
/// The disc's Java is trying to PAINT and has nowhere to paint to. A player
/// without a graphics plane is not a player with no menus -- it is a player
/// whose BD-J does not finish loading.
#[derive(Clone, Debug)]
pub enum Overlay {
    /// Create the plane. Everything after is in these coordinates.
    Init {
        w: u16,
        h: u16,
    },
    /// Draw a rectangle of ARGB pixels at `(x, y)`.
    ///
    /// The pixels are COPIED out of libbluray's buffer: it owns that memory and
    /// may reuse it the moment the callback returns.
    Draw {
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        argb: Vec<u32>,
    },
    /// Everything drawn so far should now be shown.
    Flush,
    /// A command whose geometry was refused. The payload was NOT copied.
    ///
    /// This is a real event and not a silent drop: a shape that was refused is
    /// the difference between a menu that is blank because the disc drew
    /// nothing and one that is blank because the player refused the drawing.
    Invalid { reason: GeometryError },
    Close,
}

/// What a handler is: called from BD-J's threads, so `Send + Sync`.
pub type OverlayHandler = std::sync::Arc<dyn Fn(Overlay) + Send + Sync>;

/// Caps for the menu plane, in pixels.
///
/// A BD-J graphics plane is at most 1920x1080 for profile 5 and 3840x2160 for
/// UHD (profile 6). The cap is the UHD size and not the 1080p one on purpose:
/// libbluray's `GraphicsResolution` has a UHD entry, and a capped-but-real
/// plane is a frame the sink can show, while a refused one is a black screen.
///
/// These are also the only defence the trampoline has: `BD_ARGB_OVERLAY` says
/// how many pixels it points at only through `w`, `h` and `stride`, and C does
/// not carry the allocation's length. A stride or region beyond these caps is
/// not something libbluray produces, so treating it as a geometry error is
/// both safe and loud.
pub const MAX_PLANE_W: u16 = 3840;
pub const MAX_PLANE_H: u16 = 2160;

/// A validated plane size. Constructing one is the only way to get past the
/// zero/overflow checks, so a sink cannot hold an impossible plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneSize {
    pub w: u16,
    pub h: u16,
}

impl PlaneSize {
    pub fn new(w: u16, h: u16) -> Result<PlaneSize, GeometryError> {
        if w == 0 || h == 0 {
            return Err(GeometryError::Empty);
        }
        if w > MAX_PLANE_W || h > MAX_PLANE_H {
            return Err(GeometryError::TooLarge { w, h });
        }
        Ok(PlaneSize { w, h })
    }
}

/// Why a rectangle of ARGB was refused.
///
/// Every variant is a read that would have gone past the buffer or outside the
/// plane. They are surfaced through [`Overlay::Invalid`] rather than silently
/// skipped: a sink that draws nothing and a sink that was handed nothing look
/// identical, and this project has already paid twice for confusing those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeometryError {
    /// Zero width or height: libbluray uses `CLOSE` for "no plane", never a
    /// zero-sized one.
    Empty,
    /// A plane or stride larger than [`MAX_PLANE_W`] / [`MAX_PLANE_H`].
    TooLarge { w: u16, h: u16 },
    /// `stride < w`. Rows would overlap and the last row would read past the
    /// end of the buffer; the first draft copied `w` pixels per row anyway.
    StrideTooSmall { stride: u16, w: u16 },
    /// `x + w` or `y + h` outside the plane announced by `INIT`.
    OutsidePlane {
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        plane: PlaneSize,
    },
    /// A `DRAW` arrived before any `INIT`. Nothing states the plane size, so
    /// there is no way to check the rectangle.
    NoPlane,
}

impl std::fmt::Display for GeometryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GeometryError::Empty => write!(f, "zero-sized ARGB region"),
            GeometryError::TooLarge { w, h } => write!(
                f,
                "ARGB region {w}x{h} exceeds the {MAX_PLANE_W}x{MAX_PLANE_H} plane cap"
            ),
            GeometryError::StrideTooSmall { stride, w } => {
                write!(f, "ARGB stride {stride} is smaller than width {w}")
            }
            GeometryError::OutsidePlane {
                x,
                y,
                w,
                h,
                plane,
            } => write!(
                f,
                "ARGB region {w}x{h} at ({x},{y}) leaves the {}x{} plane",
                plane.w, plane.h
            ),
            GeometryError::NoPlane => write!(f, "ARGB draw before the plane was initialised"),
        }
    }
}

/// The state behind the C handle: the handler and the plane it was told about.
///
/// The plane size is kept HERE rather than in the caller because libbluray's
/// callbacks arrive on its BD-J thread with no other context. A handler that
/// only sees each event has to be told the size once and then cannot check any
/// later draw against it.
struct OverlayState {
    handler: OverlayHandler,
    plane: std::sync::Mutex<Option<PlaneSize>>,
}

impl OverlayState {
    fn plane(&self) -> Option<PlaneSize> {
        *self
            .plane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_plane(&self, size: Option<PlaneSize>) {
        *self
            .plane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = size;
    }
}

/// Turn one C draw into a validated [`Overlay`], copying the pixels out.
///
/// # Why the copy is row by row
///
/// `argb` points at the first DIRTY pixel (`img + x0 + y0 * w` in
/// `bd_bdj_osd_cb`), and `stride` is the FULL plane width while `w` is the
/// dirty width. So the rows are `stride` apart and only `w` pixels of each are
/// ours. Copying `w * h` contiguous pixels — the first draft's shape — read the
/// right first row and every subsequent row shifted.
fn checked_draw(
    o: &ffi::BD_ARGB_OVERLAY,
    plane: Option<PlaneSize>,
) -> Result<Overlay, GeometryError> {
    let plane = plane.ok_or(GeometryError::NoPlane)?;
    if o.w == 0 || o.h == 0 || o.argb.is_null() {
        return Err(GeometryError::Empty);
    }
    if o.w > MAX_PLANE_W || o.h > MAX_PLANE_H || o.stride > MAX_PLANE_W {
        return Err(GeometryError::TooLarge {
            w: o.w.max(o.stride),
            h: o.h,
        });
    }
    if o.stride < o.w {
        return Err(GeometryError::StrideTooSmall {
            stride: o.stride,
            w: o.w,
        });
    }
    if usize::from(o.x) + usize::from(o.w) > usize::from(plane.w)
        || usize::from(o.y) + usize::from(o.h) > usize::from(plane.h)
    {
        return Err(GeometryError::OutsidePlane {
            x: o.x,
            y: o.y,
            w: o.w,
            h: o.h,
            plane,
        });
    }
    let mut px = Vec::with_capacity(usize::from(o.w) * usize::from(o.h));
    for row in 0..usize::from(o.h) {
        let start = row * usize::from(o.stride);
        // Safe: the geometry above bounds `start + w` within the stride/h the
        // caller declared, and libbluray owns at least `h * stride` pixels.
        let line = unsafe { std::slice::from_raw_parts(o.argb.add(start), usize::from(o.w)) };
        px.extend_from_slice(line);
    }
    Ok(Overlay::Draw {
        x: o.x,
        y: o.y,
        w: o.w,
        h: o.h,
        argb: px,
    })
}

unsafe extern "C" fn overlay_trampoline(
    handle: *mut std::ffi::c_void,
    ov: *const ffi::BD_ARGB_OVERLAY,
) {
    // Unwinding into C is UB, and this is called from the disc's own Java.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() || ov.is_null() {
            return;
        }
        let st = &*(handle as *const OverlayState);
        let o = &*ov;
        let msg = match o.cmd {
            ffi::BD_ARGB_OVERLAY_INIT => match PlaneSize::new(o.w, o.h) {
                Ok(size) => {
                    st.set_plane(Some(size));
                    Overlay::Init {
                        w: size.w,
                        h: size.h,
                    }
                }
                Err(reason) => Overlay::Invalid { reason },
            },
            ffi::BD_ARGB_OVERLAY_CLOSE => {
                st.set_plane(None);
                Overlay::Close
            }
            ffi::BD_ARGB_OVERLAY_FLUSH => Overlay::Flush,
            ffi::BD_ARGB_OVERLAY_DRAW => match checked_draw(o, st.plane()) {
                Ok(draw) => draw,
                Err(reason) => Overlay::Invalid { reason },
            },
            _ => return,
        };
        (st.handler)(msg);
    }));
}


/// What one `read` produced: bytes, and whatever the engine said meanwhile.
pub struct Read {
    pub bytes: usize,
    pub event: Event,
}

impl Disc {
    /// Open a disc directory — a mount point, or a decrypted dump.
    ///
    /// `keyfile` is libaacs' `KEYDB.cfg` and is **deliberately not exposed**:
    /// this crate's whole point is that decryption does not come from there.
    /// Plaintext trees need no key, and encrypted ones are served through
    /// [`Disc::open_files`].
    pub fn open_dir(path: &Path) -> Result<Disc, String> {
        let bd = unsafe { ffi::bd_init() };
        if bd.is_null() {
            return Err("bd_init returned NULL -- libbluray could not initialise".into());
        }
        let c = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("{}: path contains a NUL byte", path.display()))?;
        // NULL keyfile: no libaacs.
        let ok = unsafe { ffi::bd_open_disc(bd, c.as_ptr(), std::ptr::null()) };
        if ok != 1 {
            unsafe { ffi::bd_close(bd) };
            return Err(format!(
                "libbluray would not open {} -- it needs the directory that CONTAINS \
                 BDMV, and BDMV/STREAM must be present to play anything",
                path.display()
            ));
        }
        Ok(Disc {
            bd,
            _source: None,
            _overlay: None,
        })
    }

    /// Open a disc served by a [`Source`] of our own — **the live path**.
    ///
    /// This is what makes a UHD disc playable: the source decrypts, so
    /// libbluray is handed plaintext and libaacs is never involved. See
    /// [`vfs`] for why the source must be `Send + Sync`.
    pub fn open_files(source: std::sync::Arc<dyn vfs::Source>) -> Result<Disc, String> {
        let bd = unsafe { ffi::bd_init() };
        if bd.is_null() {
            return Err("bd_init returned NULL -- libbluray could not initialise".into());
        }
        // Boxed so the address is stable: libbluray keeps this pointer for the
        // life of the disc.
        let boxed = Box::new(source);
        let handle = (&*boxed) as *const std::sync::Arc<dyn vfs::Source> as *mut std::ffi::c_void;
        let ok =
            unsafe { ffi::bd_open_files(bd, handle, Some(vfs::open_dir), Some(vfs::open_file)) };
        if ok != 1 {
            unsafe { ffi::bd_close(bd) };
            return Err("libbluray refused the filesystem we served it".into());
        }
        Ok(Disc {
            bd,
            _source: Some(boxed),
            _overlay: None,
        })
    }

    /// Tell the disc what kind of player it is running on.
    ///
    /// # Why a player that claims nothing gets no menu
    ///
    /// BD-J reads these registers to decide what it may do. Left at their
    /// defaults, the disc's Java can conclude the player cannot show graphics
    /// and simply never paint — which is indistinguishable, from the outside,
    /// from a disc with no menu. MEASURED on ALIEN: without them the Xlet loads
    /// and registers a key-interest table (`BD_EVENT_KEY_INTEREST_TABLE`) but
    /// issues zero draws.
    ///
    /// The values claim a capable, region-free, profile-6 (UHD) player, because
    /// that is what this project is: it has already decrypted an AACS 2.0 disc
    /// by the time anything here runs.
    ///
    /// The audio, video and text masks are the reference player's, not the
    /// smallest values that happen to work. Under-declared capabilities are
    /// invisible in a log — the disc's Java simply chooses not to offer a track
    /// or a menu entry — so matching the reference is the only check available.
    pub fn declare_a_capable_player(&mut self) {
        // (setting, value), from `bluray.h`'s bd_player_setting enum.
        const SETTINGS: &[(u32, u32)] = &[
            // Secondary-stream HD and 25/50 Hz video (player_settings.h).
            (29, 0x0000_0003), // VIDEO_CAP
            // Surround variants of every LPCM, DD+, DTS-HD, DD and MLP format.
            (15, 0x0000_AAAA), // AUDIO_CAP
            (23, 0x0000_0001), // DISPLAY_CAP
            (24, 0x0000_0001), // 3D_CAP
            (25, 0x0000_0001), // UHD_CAP
            (26, 0x0000_0001), // UHD_DISPLAY_CAP
            // Every text-subtitle format the reference player advertises.
            (30, 0x0001_FFFF),           // TEXT_CAP
            (13, 0x0000_00ff),           // PARENTAL: no restriction
            (20, 0x0000_0002),           // REGION_CODE: B. Any value beats none.
            (31, PLAYER_PROFILE_6_V3_0), // PLAYER_PROFILE: profile 6 (UHD)
            (0x101, 1),                  // PERSISTENT_STORAGE: BD-J expects somewhere to write
        ];
        for (idx, value) in SETTINGS {
            unsafe { ffi::bd_set_player_setting(self.bd, *idx, *value) };
        }
        for (idx, value) in [(16, "eng"), (17, "eng"), (18, "eng"), (19, "US")] {
            if let Ok(c) = std::ffi::CString::new(value) {
                unsafe { ffi::bd_set_player_setting_str(self.bd, idx, c.as_ptr()) };
            }
        }
    }

    /// Take the menu graphics. **Call this before [`Disc::play`]** — see
    /// [`Overlay`] for what happens when nobody does.
    pub fn on_overlay(&mut self, handler: OverlayHandler) {
        let boxed = Box::new(OverlayState {
            handler,
            plane: std::sync::Mutex::new(None),
        });
        let h = (&*boxed) as *const OverlayState as *mut std::ffi::c_void;
        unsafe {
            ffi::bd_register_argb_overlay_proc(
                self.bd,
                h,
                Some(overlay_trampoline),
                std::ptr::null_mut(),
            )
        };
        self._overlay = Some(boxed);
    }

    /// How many titles the disc offers, by libbluray's own count.
    ///
    /// `flags` is `TITLES_RELEVANT` (3) for what a player would list. This is
    /// NOT the same question `ldb_disc::titles` answers — that one reproduces
    /// MakeMKV's choice — and the two are expected to differ.
    ///
    /// `min_seconds` is in SECONDS, as `bluray.h:458` documents
    /// (`bd_get_titles`' `min_title_length`). It used to be multiplied by
    /// 90 000 — the 45 kHz clock — which no caller noticed only because every
    /// one of them passed 0; a nonzero value would have filtered out every
    /// title.
    pub fn titles(&mut self, min_seconds: u32) -> u32 {
        unsafe { ffi::bd_get_titles(self.bd, 3, min_seconds) }
    }

    /// Start the disc as a player does: first playback, then the top menu.
    pub fn play(&mut self) -> Result<(), String> {
        match unsafe { ffi::bd_play(self.bd) } {
            1 => Ok(()),
            _ => Err("bd_play refused -- the disc has no playable navigation".into()),
        }
    }

    /// Start one title directly, skipping first playback.
    pub fn play_title(&mut self, title: u32) -> Result<(), String> {
        match unsafe { ffi::bd_play_title(self.bd, title) } {
            1 => Ok(()),
            _ => Err(format!("bd_play_title({title}) refused")),
        }
    }

    /// Read stream bytes, and drain one navigation event with them.
    ///
    /// Zero bytes is NOT an error: a menu with a still frame produces events and
    /// no stream at all, which is exactly the state a menu player spends most of
    /// its time in.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<Read, String> {
        let mut ev = ffi::BD_EVENT::default();
        let n = unsafe { ffi::bd_read_ext(self.bd, buf.as_mut_ptr(), buf.len() as i32, &mut ev) };
        if n < 0 {
            return Err("bd_read_ext failed".into());
        }
        Ok(Read {
            bytes: n as usize,
            event: Event::from(ev),
        })
    }

    /// Take one pending event without reading any stream.
    /// SCAN-KEEP: the companion to `read`: take a pending event WITHOUT pulling stream
    /// bytes. The pair is the whole of libbluray's event model; having only the
    /// reading half would force a caller that just wants to drain events to move
    /// video.
    pub fn next_event(&mut self) -> Event {
        let mut ev = ffi::BD_EVENT::default();
        if unsafe { ffi::bd_get_event(self.bd, &mut ev) } == 0 {
            return Event::None;
        }
        Event::from(ev)
    }

    /// Press a remote-control key. `pts` of `-1` means "now".
    pub fn press(&mut self, k: u32) -> Result<(), String> {
        match unsafe { ffi::bd_user_input(self.bd, -1, k) } {
            n if n >= 0 => Ok(()),
            _ => Err(format!("the disc refused key {k}")),
        }
    }
}

impl Drop for Disc {
    fn drop(&mut self) {
        if !self.bd.is_null() {
            unsafe { ffi::bd_close(self.bd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The constants are transcribed from C headers, and a transcription that
    /// nobody checks is a guess. The first draft had SEEK as 21 and the keys as
    /// bit flags; both were wrong.
    #[test]
    fn transcribed_constants_match_the_headers() {
        assert_eq!(event::SEEK, 24);
        assert_eq!(event::STILL, 25);
        assert_eq!(event::IDLE, 28);
        assert_eq!(event::MENU, 30);
        // Ordinals, not flags: ENTER is 16, not 1 << 5.
        assert_eq!(key::UP, 12);
        assert_eq!(key::ENTER, 16);
        assert_eq!(key::ROOT_MENU, 10);
    }

    /// libbluray's BD-J tests PSR31 as a packed profile/version, not as an
    /// ordinal: the Xlet checks `(psr31 & 0xffff) >= 768`. Writing `6` here
    /// silently demotes the player to Profile 1 v1.1, so the value is pinned
    /// against the header's own `(0x00 << 16) | 0x0300`.
    #[test]
    fn the_uhd_player_profile_is_the_packed_psr31_value() {
        assert_eq!(PLAYER_PROFILE_6_V3_0, 0x0300);
        assert_eq!(PLAYER_PROFILE_6_V3_0, 768);
        assert_ne!(
            PLAYER_PROFILE_6_V3_0, 6,
            "6 is not profile 6: libbluray reads the low 16 bits as a version"
        );
    }

    #[test]
    fn a_missing_disc_is_an_error_not_a_panic() {
        // `unwrap_err` would need `Disc: Debug`, and a Debug on a raw handle
        // prints a pointer nobody can use. Matched instead.
        match Disc::open_dir(Path::new("/nonexistent/bdmv")) {
            Err(e) => assert!(e.contains("libbluray would not open"), "{e}"),
            Ok(_) => panic!("a path that does not exist opened as a disc"),
        }
    }

    // -- the overlay trampoline ------------------------------------------------

    fn handler(sink: Arc<std::sync::Mutex<Vec<Overlay>>>) -> OverlayHandler {
        Arc::new(move |o| sink.lock().unwrap().push(o))
    }

    /// Dispatch one C struct through the real trampoline, with a plane state
    /// that can be seeded for tests that start mid-stream.
    fn dispatch(
        state: &OverlayState,
        cmd: u8,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        stride: u16,
        argb: *const u32,
    ) {
        let ov = ffi::BD_ARGB_OVERLAY {
            pts: -1,
            plane: 1,
            cmd,
            x,
            y,
            w,
            h,
            stride,
            argb,
        };
        let handle = (state as *const OverlayState).cast_mut().cast::<std::ffi::c_void>();
        unsafe { overlay_trampoline(handle, &ov) };
    }

    fn state(got: Arc<std::sync::Mutex<Vec<Overlay>>>) -> OverlayState {
        OverlayState {
            handler: handler(got),
            plane: std::sync::Mutex::new(None),
        }
    }

    /// `stride` is in PIXELS and is not `w`. The dirty rectangle starts at
    /// `x = 1` in a 4-pixel-wide plane, so the second row's first pixel is at
    /// offset 4, not at offset 2. A contiguous `w * h` copy gets this wrong and
    /// looked right on a first row.
    #[test]
    fn a_draw_copies_rows_by_stride_not_contiguously() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        let buf: [u32; 8] = [10, 11, 12, 13, 20, 21, 22, 23];
        dispatch(&st, ffi::BD_ARGB_OVERLAY_INIT, 0, 0, 4, 2, 0, std::ptr::null());
        dispatch(
            &st,
            ffi::BD_ARGB_OVERLAY_DRAW,
            1,
            0,
            2,
            2,
            4,
            buf[1..].as_ptr(),
        );
        let got = got.lock().unwrap();
        match &got[1] {
            Overlay::Draw { x: 1, y: 0, w: 2, h: 2, argb } => {
                assert_eq!(argb.as_slice(), &[11u32, 12, 21, 22]);
            }
            other => panic!("expected a 2x2 dirty draw, got {other:?}"),
        }
    }

    /// A stride smaller than the width used to read past the end of the last
    /// row. It is refused, and the refusal is VISIBLE rather than a dropped
    /// command nobody can see.
    #[test]
    fn a_stride_smaller_than_the_width_is_refused() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        let buf: [u32; 4] = [1, 2, 3, 4];
        dispatch(&st, ffi::BD_ARGB_OVERLAY_INIT, 0, 0, 4, 2, 0, std::ptr::null());
        dispatch(
            &st,
            ffi::BD_ARGB_OVERLAY_DRAW,
            0,
            0,
            4,
            2,
            3,
            buf.as_ptr(),
        );
        let got = got.lock().unwrap();
        assert!(
            matches!(
                got.last(),
                Some(Overlay::Invalid {
                    reason: GeometryError::StrideTooSmall { stride: 3, w: 4 }
                })
            ),
            "{got:?}"
        );
    }

    #[test]
    fn a_region_outside_the_plane_is_refused() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        let buf: [u32; 4] = [1, 2, 3, 4];
        dispatch(&st, ffi::BD_ARGB_OVERLAY_INIT, 0, 0, 4, 2, 0, std::ptr::null());
        dispatch(
            &st,
            ffi::BD_ARGB_OVERLAY_DRAW,
            3,
            0,
            2,
            1,
            4,
            buf.as_ptr(),
        );
        let got = got.lock().unwrap();
        assert!(
            matches!(
                got.last(),
                Some(Overlay::Invalid {
                    reason: GeometryError::OutsidePlane { .. }
                })
            ),
            "{got:?}"
        );
    }

    #[test]
    fn a_draw_before_init_has_no_plane_to_check_against() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        let buf: [u32; 1] = [7];
        dispatch(
            &st,
            ffi::BD_ARGB_OVERLAY_DRAW,
            0,
            0,
            1,
            1,
            1,
            buf.as_ptr(),
        );
        assert!(matches!(
            got.lock().unwrap().as_slice(),
            [Overlay::Invalid {
                reason: GeometryError::NoPlane
            }]
        ));
    }

    /// The cap is what makes the trampoline safe without knowing the C
    /// allocation's length: beyond it, nothing is copied.
    #[test]
    fn an_oversized_plane_or_region_is_refused() {
        assert_eq!(
            PlaneSize::new(MAX_PLANE_W + 1, 1),
            Err(GeometryError::TooLarge {
                w: MAX_PLANE_W + 1,
                h: 1
            })
        );
        assert_eq!(PlaneSize::new(0, 1), Err(GeometryError::Empty));

        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        let buf = vec![0u32; 8];
        dispatch(&st, ffi::BD_ARGB_OVERLAY_INIT, 0, 0, 4, 2, 0, std::ptr::null());
        dispatch(
            &st,
            ffi::BD_ARGB_OVERLAY_DRAW,
            0,
            0,
            4,
            2,
            MAX_PLANE_W + 1,
            buf.as_ptr(),
        );
        assert!(matches!(
            got.lock().unwrap().last(),
            Some(Overlay::Invalid {
                reason: GeometryError::TooLarge { .. }
            })
        ));
    }

    /// INIT followed by CLOSE must not leave a stale plane behind: a later DRAW
    /// then has nothing to validate against and is refused rather than checked
    /// against the plane of a menu that is gone.
    #[test]
    fn close_forgets_the_plane() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let st = state(got.clone());
        dispatch(&st, ffi::BD_ARGB_OVERLAY_INIT, 0, 0, 4, 2, 0, std::ptr::null());
        dispatch(&st, ffi::BD_ARGB_OVERLAY_CLOSE, 0, 0, 0, 0, 0, std::ptr::null());
        assert_eq!(st.plane(), None);
    }
}
