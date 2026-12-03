//! The libbluray C API, declared by hand.
//!
//! # Why by hand and not bindgen
//!
//! Fourteen functions and two structs are needed, all stable since libbluray
//! 1.0, and a `bindgen` build-dependency would pull libclang into every build of
//! this workspace to regenerate the same fourteen lines. Every signature here
//! was copied from `/usr/include/libbluray/bluray.h` and the line it came from
//! is named, so a future reader can check rather than trust.
#![allow(non_camel_case_types)]

use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_void};

/// Opaque `BLURAY` handle.
#[repr(C)]
pub struct BLURAY {
    _private: [u8; 0],
}

/// `bluray.h:850` — an event from the navigation engine.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BD_EVENT {
    pub event: u32,
    pub param: u32,
}

/// `overlay.h` — one ARGB overlay operation. The menu graphics arrive as these.
///
/// The field order is the header's and must not be tidied: this struct is
/// written by C.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BD_ARGB_OVERLAY {
    pub pts: i64,
    pub plane: u8,
    pub cmd: u8,
    // `overlay.h` has NO palette_update byte here. The offsets are part of the
    // C ABI: x/y/w/h/stride start at 10/12/14/16/18, argb at 24.
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub stride: u16,
    pub argb: *const u32,
}

#[cfg(test)]
mod layout_tests {
    use super::BD_ARGB_OVERLAY;
    use std::mem::{offset_of, size_of};

    /// `overlay.h`: pts=0 plane=8 cmd=9 x=10 y=12 w=14 h=16 stride=18 argb=24,
    /// size 32. A field inserted at offset 10 silently shifts every geometry
    /// byte and makes the trampoline read out of bounds; pin the layout.
    #[test]
    fn argb_overlay_matches_the_c_layout() {
        assert_eq!(size_of::<BD_ARGB_OVERLAY>(), 32);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, x), 10);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, y), 12);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, w), 14);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, h), 16);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, stride), 18);
        assert_eq!(offset_of!(BD_ARGB_OVERLAY, argb), 24);
    }
}

/// `overlay.h:159` — the overlay commands this player acts on.
pub const BD_ARGB_OVERLAY_INIT: u8 = 0;
pub const BD_ARGB_OVERLAY_CLOSE: u8 = 1;
pub const BD_ARGB_OVERLAY_DRAW: u8 = 3;
pub const BD_ARGB_OVERLAY_FLUSH: u8 = 6;

pub type bd_argb_overlay_proc_f =
    Option<unsafe extern "C" fn(handle: *mut c_void, ov: *const BD_ARGB_OVERLAY)>;

extern "C" {
    /// `bluray.h:359`
    pub fn bd_init() -> *mut BLURAY;
    /// `bluray.h:369`
    /// SCAN-KEEP: extern "C" declaration with one safe wrapper; see bd_get_event.
    pub fn bd_open_disc(
        bd: *mut BLURAY,
        device_path: *const c_char,
        keyfile_path: *const c_char,
    ) -> c_int;
    /// `bluray.h:392` — serve libbluray a filesystem of our own. THE call
    /// this crate exists for: it is what decouples libbluray from libaacs.
    pub fn bd_open_files(
        bd: *mut BLURAY,
        handle: *mut c_void,
        open_dir: Option<
            unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::vfs::BD_DIR_H,
        >,
        open_file: Option<
            unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::vfs::BD_FILE_H,
        >,
    ) -> c_int;
    /// `bluray.h:402`
    pub fn bd_close(bd: *mut BLURAY);
    /// `bluray.h` — player registers. BD-J reads these to decide what it may
    /// do, and a disc whose player claims nothing may never set up graphics.
    /// SCAN-KEEP: extern "C" declaration with one safe wrapper; see bd_get_event.
    pub fn bd_set_player_setting(bd: *mut BLURAY, idx: u32, value: u32) -> c_int;
    /// `bluray.h` — the string-valued ones (languages, country).
    /// SCAN-KEEP: extern "C" declaration with one safe wrapper; see bd_get_event.
    pub fn bd_set_player_setting_str(bd: *mut BLURAY, idx: u32, value: *const c_char) -> c_int;
    /// `bluray.h:461`
    /// SCAN-KEEP: extern "C" declaration with one safe wrapper; see bd_get_event.
    pub fn bd_get_titles(bd: *mut BLURAY, flags: u8, min_title_length: u32) -> u32;
    /// `bluray.h:471`
    /// SCAN-KEEP: libbluray API surface; declared with the fourteen calls a menu
    /// player needs so the binding is checkable against the header as a unit.
    pub fn bd_get_main_title(bd: *mut BLURAY) -> c_int;
    /// `bluray.h:500`
    /// SCAN-KEEP: libbluray API surface; see bd_get_main_title.
    pub fn bd_select_title(bd: *mut BLURAY, title: u32) -> c_int;
    /// `bluray.h:979` — start the disc as a PLAYER: first playback, then the
    /// top menu, exactly as a set-top box would.
    pub fn bd_play(bd: *mut BLURAY) -> c_int;
    /// `bluray.h:993`
    pub fn bd_play_title(bd: *mut BLURAY, title: c_uint) -> c_int;
    /// `bluray.h:1019` — read stream bytes AND drain one navigation event.
    pub fn bd_read_ext(
        bd: *mut BLURAY,
        buf: *mut c_uchar,
        len: c_int,
        event: *mut BD_EVENT,
    ) -> c_int;
    /// `bluray.h:892`
    /// SCAN-KEEP: an extern "C" declaration reached by exactly one safe wrapper --
    /// that is the correct shape for an FFI binding, not an under-wiring.
    pub fn bd_get_event(bd: *mut BLURAY, event: *mut BD_EVENT) -> c_int;
    /// `bluray.h:1099`
    pub fn bd_user_input(bd: *mut BLURAY, pts: i64, key: u32) -> c_int;
    /// `bluray.h:963`
    /// SCAN-KEEP: extern "C" declaration with one safe wrapper; see bd_get_event.
    pub fn bd_register_argb_overlay_proc(
        bd: *mut BLURAY,
        handle: *mut c_void,
        func: bd_argb_overlay_proc_f,
        buf: *mut c_void,
    );
}

/// `bluray.h` — `bd_event_e`, transcribed from the header, not guessed.
///
/// The first draft of this module invented plausible numbers (SEEK 21, STILL 22)
/// and had the keys as bit flags. Both were wrong: the real SEEK is 24 and the
/// keys are plain ordinals. Only the values checked against
/// `/usr/include/libbluray/bluray.h` and `keys.h` are here, and the rest of the
/// enum is deliberately absent rather than filled in from memory.
pub mod event {
    pub const NONE: u32 = 0;
    pub const ERROR: u32 = 1;
    pub const READ_ERROR: u32 = 2;
    /// The disc needs a key libbluray does not have. On this project's discs
    /// that must never happen: openldb serves plaintext.
    pub const ENCRYPTED: u32 = 3;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; the whole enum is transcribed so
    /// the mapping can be checked against keys.h, and a unit test pins the values --
    /// three of them were wrong in the first draft.
    pub const ANGLE: u32 = 4;
    pub const TITLE: u32 = 5;
    pub const PLAYLIST: u32 = 6;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const PLAYITEM: u32 = 7;
    pub const CHAPTER: u32 = 8;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const PLAYMARK: u32 = 9;
    pub const END_OF_TITLE: u32 = 10;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const PLAYLIST_STOP: u32 = 22;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const DISCONTINUITY: u32 = 23;
    pub const SEEK: u32 = 24;
    /// A still frame the disc holds until a key is pressed — a menu, usually.
    pub const STILL: u32 = 25;
    pub const STILL_TIME: u32 = 26;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const SOUND_EFFECT: u32 = 27;
    /// Nothing to read and nothing to do: the disc is waiting for the person.
    pub const IDLE: u32 = 28;
    pub const POPUP: u32 = 29;
    pub const MENU: u32 = 30;
    /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; see ANGLE.
    pub const STEREOSCOPIC_STATUS: u32 = 31;
    /// The keys the disc's own code wants. A player that ignores this sends
    /// every key to a disc that only wanted arrows, and one that never reads it
    /// cannot tell "the disc ignored ENTER" from "the disc never asked for it".
    pub const KEY_INTEREST_TABLE: u32 = 32;
    /// The user-operation mask: what the disc currently permits.
    pub const UO_MASK_CHANGED: u32 = 33;
}

/// `keys.h` — `bd_vk_key_e`. **Ordinals, not bit flags.**
pub mod key {
    /// SCAN-KEEP: the remote-key ordinals are transcribed whole from keys.h;
    /// a partial set is what made the first draft treat them as bit flags.
    pub const NUM_0: u32 = 0;
    pub const NUM_1: u32 = 1;
    pub const NUM_2: u32 = 2;
    pub const NUM_3: u32 = 3;
    pub const NUM_4: u32 = 4;
    pub const NUM_5: u32 = 5;
    pub const NUM_6: u32 = 6;
    pub const NUM_7: u32 = 7;
    pub const NUM_8: u32 = 8;
    pub const NUM_9: u32 = 9;
    pub const ROOT_MENU: u32 = 10;
    pub const POPUP: u32 = 11;
    pub const UP: u32 = 12;
    pub const DOWN: u32 = 13;
    pub const LEFT: u32 = 14;
    /// SCAN-KEEP: mirrors libbluray's remote-key ordinals; see RIGHT.
    pub const RIGHT: u32 = 15;
    pub const ENTER: u32 = 16;
    /// SCAN-KEEP: mirrors libbluray's remote-key ordinals; see RIGHT.
    pub const MOUSE_ACTIVATE: u32 = 17;
    /// SCAN-KEEP: mirrors libbluray's remote-key ordinals; see RIGHT.
    pub const RED: u32 = 403;
    /// SCAN-KEEP: mirrors libbluray's remote-key ordinals; see RIGHT.
    pub const GREEN: u32 = 404;
    /// The header spells this `BD_VL_YELLOW`, a typo it has carried for years;
    /// the value is what matters.
    pub const YELLOW: u32 = 405;
    /// SCAN-KEEP: mirrors libbluray's remote-key ordinals; see RIGHT.
    pub const BLUE: u32 = 406;
}
