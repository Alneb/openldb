//! **The two lifecycles a menu player has** — the session's, and the Xlet's.
//!
//! # Why they are separate
//!
//! They are not the same clock. A session is opened, started, pumped and closed;
//! an Xlet is loaded from a BDJO, initialised, started and later paused or
//! destroyed, and libbluray drives that second sequence on its own Java threads.
//! Folding them into one enum would make "the player is running" mean "an Xlet
//! exists", which is false on an HDMV disc and false for the first seconds of a
//! BD-J one.
//!
//! # What is measured, and what is inferred
//!
//! libbluray's order is read from `BDJLoader`/`BDJAppProxy` and confirmed in the
//! log of a real run:
//!
//! ```text
//!   loadN:   getBdjo -> GUIManager.setVisible(true) -> mount JARs
//!            -> new BDJXletContext -> proxy.start() (initXlet then startXlet)
//!   unload:  proxy.stop() (pauseXlet then destroyXlet) -> setVisible(false)
//! ```
//!
//! A player cannot see those calls directly. What it CAN see is the overlay
//! `INIT`/`DRAW` that follows the first paint, and `bd_close`, which stops the
//! Xlet. So [`XletLifecycle`] marks `Initialized` and `Active` at the first
//! frame and `Destroyed` when the session closes. Anything finer would be a
//! guess printed as a fact.

use crate::bdjo::XletApp;

/// Where the player is in its own life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Closed,
    /// libbluray has the disc open and player registers are declared.
    Opened,
    /// `bd_play`/`bd_play_title` accepted; the title has not been pumped yet.
    Started,
    /// Reading navigation and frames.
    Running,
    /// The disc's graphics plane is up and painting.
    Menu,
    /// The run ended by its own deadline or event limit.
    Stopped,
    /// A hard error stopped the session.
    Failed,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Closed => "closed",
            Phase::Opened => "opened",
            Phase::Started => "started",
            Phase::Running => "running",
            Phase::Menu => "menu",
            Phase::Stopped => "stopped",
            Phase::Failed => "failed",
        }
    }
}

/// A transition the state machine does not allow.
///
/// Returned rather than silently ignored: a caller doing `start()` on a closed
/// session and getting `Ok`, then no frames, is the shape of bug this project
/// has paid for twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub from: Phase,
    pub action: &'static str,
}

impl std::fmt::Display for Transition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot {} a session that is {}",
            self.action,
            self.from.name()
        )
    }
}

impl std::error::Error for Transition {}

/// The player's own state, with the legal arrows in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifecycle {
    phase: Phase,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Lifecycle {
            phase: Phase::Closed,
        }
    }
}

impl Lifecycle {
    pub fn new() -> Lifecycle {
        Lifecycle::default()
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    fn move_to(&mut self, to: Phase) {
        self.phase = to;
    }

    fn bad(&self, action: &'static str) -> Transition {
        Transition {
            from: self.phase,
            action,
        }
    }

    pub fn open(&mut self) -> Result<(), Transition> {
        match self.phase {
            Phase::Closed => {
                self.move_to(Phase::Opened);
                Ok(())
            }
            _ => Err(self.bad("open")),
        }
    }

    pub fn start(&mut self) -> Result<(), Transition> {
        match self.phase {
            Phase::Opened => {
                self.move_to(Phase::Started);
                Ok(())
            }
            _ => Err(self.bad("start")),
        }
    }

    /// The first read. Idempotent while running or showing a menu: a pump may
    /// be entered more than once in a long session.
    pub fn running(&mut self) -> Result<(), Transition> {
        match self.phase {
            Phase::Started | Phase::Running | Phase::Menu => {
                self.move_to(Phase::Running);
                Ok(())
            }
            _ => Err(self.bad("pump")),
        }
    }

    /// The disc's graphics plane appeared (`true`) or went away (`false`).
    pub fn menu(&mut self, visible: bool) -> Result<(), Transition> {
        match (visible, self.phase) {
            (true, Phase::Started | Phase::Running | Phase::Menu) => {
                self.move_to(Phase::Menu);
                Ok(())
            }
            (false, Phase::Menu) => {
                self.move_to(Phase::Running);
                Ok(())
            }
            // A menu-closed event on a session that never had a plane is a
            // harmless late notification from libbluray, not a state error.
            (false, Phase::Running | Phase::Started) => Ok(()),
            _ => Err(self.bad(if visible {
                "show a menu in"
            } else {
                "hide a menu in"
            })),
        }
    }

    pub fn stop(&mut self) -> Result<(), Transition> {
        match self.phase {
            Phase::Started | Phase::Running | Phase::Menu => {
                self.move_to(Phase::Stopped);
                Ok(())
            }
            _ => Err(self.bad("stop")),
        }
    }

    pub fn fail(&mut self) -> Result<(), Transition> {
        match self.phase {
            Phase::Failed | Phase::Closed => Err(self.bad("fail")),
            _ => {
                self.move_to(Phase::Failed);
                Ok(())
            }
        }
    }

    /// Idempotent: `Drop` calls this, and so does a caller that wants to close
    /// early. A second close is not an error; it is the same end state.
    pub fn close(&mut self) -> Result<(), Transition> {
        self.move_to(Phase::Closed);
        Ok(())
    }
}

/// The BD-J Xlet's own life, as a player can observe it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XletState {
    /// The BDJO named it and the JAR is present, but no frame has appeared.
    Loaded,
    /// `initXlet` has run.
    Initialized,
    /// `startXlet` has run; the Xlet is painting or waiting.
    Active,
    /// `pauseXlet` has run.
    Paused,
    /// `destroyXlet`/`bd_close` has run.
    Destroyed,
    /// The platform reported a failure. Terminal.
    Failed,
}

impl XletState {
    pub fn name(self) -> &'static str {
        match self {
            XletState::Loaded => "loaded",
            XletState::Initialized => "initialized",
            XletState::Active => "active",
            XletState::Paused => "paused",
            XletState::Destroyed => "destroyed",
            XletState::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XletTransition {
    pub from: XletState,
    pub action: &'static str,
}

impl std::fmt::Display for XletTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot {} an Xlet that is {}",
            self.action,
            self.from.name()
        )
    }
}

impl std::error::Error for XletTransition {}

/// What the player knows about the Xlet it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XletLifecycle {
    app: XletApp,
    state: XletState,
}

impl XletLifecycle {
    pub fn load(app: XletApp) -> XletLifecycle {
        XletLifecycle {
            app,
            state: XletState::Loaded,
        }
    }

    pub fn app(&self) -> &XletApp {
        &self.app
    }

    pub fn state(&self) -> XletState {
        self.state
    }

    fn bad(&self, action: &'static str) -> XletTransition {
        XletTransition {
            from: self.state,
            action,
        }
    }

    /// `initXlet`. Only from `Loaded`: a second init is a platform bug, not a
    /// no-op.
    pub fn init(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Loaded => {
                self.state = XletState::Initialized;
                Ok(())
            }
            _ => Err(self.bad("initialise")),
        }
    }

    /// `startXlet`. Legal from `Initialized` and from `Paused` — that is the
    /// pair of arrows the Xlet API defines.
    pub fn start(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Initialized | XletState::Paused => {
                self.state = XletState::Active;
                Ok(())
            }
            _ => Err(self.bad("start")),
        }
    }

    /// `pauseXlet`. Only an active Xlet can be paused.
    pub fn pause(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Active => {
                self.state = XletState::Paused;
                Ok(())
            }
            _ => Err(self.bad("pause")),
        }
    }

    /// `destroyXlet`/`bd_close`. Legal from every non-terminal state, because a
    /// platform may shut an Xlet down before it ever initialised; a second
    /// destroy is refused so a double-shutdown cannot pass as one.
    pub fn destroy(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Destroyed | XletState::Failed => Err(self.bad("destroy")),
            _ => {
                self.state = XletState::Destroyed;
                Ok(())
            }
        }
    }

    /// The platform's failure. Terminal; `destroy` after it is still refused.
    pub fn fail(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Failed | XletState::Destroyed => Err(self.bad("fail")),
            _ => {
                self.state = XletState::Failed;
                Ok(())
            }
        }
    }

    /// The first completed frame proves the Xlet reached `startXlet`: libbluray
    /// only opens the overlay from `BDRootWindow.sync`, which runs after the
    /// Xlet made the root visible. Idempotent while active.
    pub fn first_frame(&mut self) -> Result<(), XletTransition> {
        match self.state {
            XletState::Loaded => {
                self.init()?;
                self.start()
            }
            XletState::Initialized => self.start(),
            XletState::Active => Ok(()),
            _ => Err(self.bad("paint")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> XletApp {
        XletApp {
            bdjo: "00001".into(),
            name: "TestXlet".into(),
            base_directory: "00001".into(),
            class_name: "TestXlet".into(),
            jar: Some("BDMV/JAR/00001.jar".into()),
            jar_exists: true,
        }
    }

    #[test]
    fn the_session_walks_open_start_run_menu_stop() {
        let mut l = Lifecycle::new();
        assert_eq!(l.phase(), Phase::Closed);
        l.open().unwrap();
        l.start().unwrap();
        l.running().unwrap();
        l.menu(true).unwrap();
        assert_eq!(l.phase(), Phase::Menu);
        l.menu(false).unwrap();
        l.stop().unwrap();
        assert_eq!(l.phase(), Phase::Stopped);
    }

    #[test]
    fn illegal_session_arrows_fail_loudly() {
        let mut l = Lifecycle::new();
        assert_eq!(
            l.start().unwrap_err(),
            Transition {
                from: Phase::Closed,
                action: "start"
            }
        );
        l.open().unwrap();
        assert_eq!(
            l.open().unwrap_err(),
            Transition {
                from: Phase::Opened,
                action: "open"
            }
        );
        assert!(l.menu(true).is_err());
        l.start().unwrap();
        l.stop().unwrap();
        assert!(l.start().is_err());
        // Close is the one idempotent arrow.
        l.close().unwrap();
        l.close().unwrap();
        assert_eq!(l.phase(), Phase::Closed);
    }

    #[test]
    fn the_xlet_follows_init_start_pause_start_destroy() {
        let mut x = XletLifecycle::load(app());
        assert_eq!(x.state(), XletState::Loaded);
        assert!(x.pause().is_err());
        x.init().unwrap();
        x.start().unwrap();
        x.pause().unwrap();
        x.start().unwrap();
        x.destroy().unwrap();
        assert_eq!(x.state(), XletState::Destroyed);
        assert!(x.destroy().is_err(), "a double destroy is not one shutdown");
        assert!(x.start().is_err());
    }

    #[test]
    fn an_xlet_that_never_initialised_can_still_be_destroyed() {
        let mut x = XletLifecycle::load(app());
        x.destroy().unwrap();
        assert!(x.init().is_err());
    }

    /// The player's only observation of the Xlet lifecycle is the first frame.
    /// It has to advance Loaded all the way to Active, because libbluray cannot
    /// paint before startXlet returned.
    #[test]
    fn the_first_frame_proves_init_and_start() {
        let mut x = XletLifecycle::load(app());
        x.first_frame().unwrap();
        assert_eq!(x.state(), XletState::Active);
        x.first_frame().unwrap();
        assert_eq!(x.state(), XletState::Active);
        assert_eq!(x.app().class_name, "TestXlet");
    }
}
