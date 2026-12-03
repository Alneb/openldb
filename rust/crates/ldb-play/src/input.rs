//! **Headless input** — the remote-control keys a run presses, and when.
//!
//! A menu player without a person is still asked to navigate: a BD-J menu can
//! wait on a key, and a proof that the input path works has to press one. The
//! script is deliberately a value and not a closure so a run can be replayed
//! from its command line and the same script produces the same trace.
//!
//! Keys are libbluray's **ordinals** (`ldb_bdnav::key`), not bit flags. The
//! first draft of the FFI binding had that wrong and every key was shifted.

use std::time::Duration;

/// One scheduled press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    at: Duration,
    key: u32,
}

/// `"500:DOWN,1500:ENTER"` — milliseconds since playback started, then a key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputScript {
    steps: Vec<Step>,
    next: usize,
}

impl InputScript {
    pub fn empty() -> InputScript {
        InputScript::default()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Parse `ms:KEY` pairs separated by commas. Times must not go backwards:
    /// a script whose order is ambiguous is rejected rather than sorted, because
    /// sorting would silently run a different experiment than the one written.
    pub fn parse(text: &str) -> Result<InputScript, String> {
        let mut steps = Vec::new();
        let mut last = Duration::ZERO;
        for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (ms, name) = item
                .split_once(':')
                .ok_or_else(|| format!("{item:?}: expected <milliseconds>:<key>"))?;
            let ms: u64 = ms
                .trim()
                .parse()
                .map_err(|_| format!("{item:?}: {ms:?} is not a number of milliseconds"))?;
            let at = Duration::from_millis(ms);
            if at < last {
                return Err(format!(
                    "{item:?}: {ms} ms is earlier than the previous key; times must not go backwards"
                ));
            }
            last = at;
            let key = key_by_name(name).ok_or_else(|| format!("{item:?}: unknown key {name:?}"))?;
            steps.push(Step { at, key });
        }
        Ok(InputScript { steps, next: 0 })
    }

    /// The keys whose time has come, in script order. Each step is returned
    /// once; pressing the same key at two times is two steps.
    pub fn due(&mut self, elapsed: Duration) -> Vec<u32> {
        let mut out = Vec::new();
        while let Some(step) = self.steps.get(self.next) {
            if step.at > elapsed {
                break;
            }
            out.push(step.key);
            self.next += 1;
        }
        out
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }
}

/// The name of a key, as the script spells it. Case-insensitive.
pub fn key_by_name(name: &str) -> Option<u32> {
    use ldb_bdnav::key;
    let n = name.trim().to_ascii_uppercase();
    let key = match n.as_str() {
        "ENTER" | "SELECT" | "OK" | "SPACE" => key::ENTER,
        "UP" => key::UP,
        "DOWN" => key::DOWN,
        "LEFT" => key::LEFT,
        "RIGHT" => key::RIGHT,
        "ROOT_MENU" | "ROOT" => key::ROOT_MENU,
        "POPUP" | "POPUP_MENU" | "MENU" => key::POPUP,
        // The keys a desktop keyboard and `scripts/openldb-bdj.lua` spell this
        // way. BD-J has no "back": the popup menu is the closest thing to
        // leaving an overlay, and the root menu is what Backspace has meant on
        // a remote since the format was defined.
        "ESCAPE" | "ESC" => key::POPUP,
        "BACKSPACE" | "BACK" => key::ROOT_MENU,
        "MOUSE_ACTIVATE" => key::MOUSE_ACTIVATE,
        "RED" => key::RED,
        "GREEN" => key::GREEN,
        "YELLOW" => key::YELLOW,
        "BLUE" => key::BLUE,
        // keys.h is zero-based and labels the keys one higher: BD_VK_0 is
        // the remote's "1". A script written in LABELS ("7") must press the
        // key the person means, so the digit names are shifted; the NUM_*
        // names stay the enum's own.
        "NUM_0" => key::NUM_0,
        "NUM_1" => key::NUM_1,
        "NUM_2" => key::NUM_2,
        "NUM_3" => key::NUM_3,
        "NUM_4" => key::NUM_4,
        "NUM_5" => key::NUM_5,
        "NUM_6" => key::NUM_6,
        "NUM_7" => key::NUM_7,
        "NUM_8" => key::NUM_8,
        "NUM_9" => key::NUM_9,
        "1" => key::NUM_0,
        "2" => key::NUM_1,
        "3" => key::NUM_2,
        "4" => key::NUM_3,
        "5" => key::NUM_4,
        "6" => key::NUM_5,
        "7" => key::NUM_6,
        "8" => key::NUM_7,
        "9" => key::NUM_8,
        "0" => key::NUM_9,
        _ => return None,
    };
    Some(key)
}

/// The canonical script name for a key, for the trace.
pub fn name_of_key(key: u32) -> &'static str {
    use ldb_bdnav::key;
    match key {
        // The trace shows the LABEL on the remote, not the zero-based enum.
        key::NUM_0 => "1",
        key::NUM_1 => "2",
        key::NUM_2 => "3",
        key::NUM_3 => "4",
        key::NUM_4 => "5",
        key::NUM_5 => "6",
        key::NUM_6 => "7",
        key::NUM_7 => "8",
        key::NUM_8 => "9",
        key::NUM_9 => "0",
        key::ROOT_MENU => "ROOT_MENU",
        key::POPUP => "POPUP",
        key::UP => "UP",
        key::DOWN => "DOWN",
        key::LEFT => "LEFT",
        key::RIGHT => "RIGHT",
        key::ENTER => "ENTER",
        key::MOUSE_ACTIVATE => "MOUSE_ACTIVATE",
        key::RED => "RED",
        key::GREEN => "GREEN",
        key::YELLOW => "YELLOW",
        key::BLUE => "BLUE",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldb_bdnav::key;

    #[test]
    fn a_script_presses_each_key_once_at_its_time() {
        let mut s = InputScript::parse("500:DOWN, 1500:ENTER").unwrap();
        assert!(s.due(Duration::from_millis(499)).is_empty());
        assert_eq!(s.due(Duration::from_millis(500)), vec![key::DOWN]);
        assert_eq!(s.due(Duration::from_millis(1499)), Vec::<u32>::new());
        assert_eq!(s.due(Duration::from_millis(1500)), vec![key::ENTER]);
        assert!(s.due(Duration::from_secs(10)).is_empty());
    }

    #[test]
    fn missing_arrows_do_not_run_backwards() {
        let e = InputScript::parse("1500:ENTER,500:DOWN").unwrap_err();
        assert!(e.contains("earlier"), "{e}");
        assert!(InputScript::parse("500:NOT_A_KEY")
            .unwrap_err()
            .contains("unknown"));
        assert!(InputScript::parse("500").unwrap_err().contains("expected"));
    }

    #[test]
    fn every_key_the_script_accepts_has_a_trace_name() {
        for (name, code) in [
            ("ENTER", key::ENTER),
            ("DOWN", key::DOWN),
            ("ROOT_MENU", key::ROOT_MENU),
            ("RED", key::RED),
        ] {
            assert_eq!(key_by_name(name), Some(code));
            assert_eq!(name_of_key(code), name);
        }
        assert_eq!(key_by_name("enter"), Some(key::ENTER));
        assert_eq!(key_by_name("1"), Some(key::NUM_0));
        assert_eq!(key_by_name("0"), Some(key::NUM_9));
        assert_eq!(key_by_name("NUM_0"), Some(key::NUM_0));
        assert_eq!(name_of_key(key::NUM_0), "1");
        assert_eq!(name_of_key(key::NUM_9), "0");
        // The names `scripts/openldb-bdj.lua` sends for a desktop keyboard.
        // ESC is the popup menu and Backspace the root menu: BD-J has no back.
        assert_eq!(key_by_name("ESCAPE"), Some(key::POPUP));
        assert_eq!(key_by_name("ESC"), Some(key::POPUP));
        assert_eq!(key_by_name("MENU"), Some(key::POPUP));
        assert_eq!(key_by_name("BACKSPACE"), Some(key::ROOT_MENU));
        assert_eq!(key_by_name("SPACE"), Some(key::ENTER));
    }
}
