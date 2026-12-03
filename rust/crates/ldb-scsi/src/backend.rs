//! The drive backend trait and the no-drive baseline.

use crate::{ScsiRequest, ScsiResult};

/// Anything that can answer the VM's SCSI questions.
pub trait Drive {
    /// A short name for logs and reports (`sgio:/dev/sg3`, `replay`, ...).
    fn name(&self) -> String;

    /// Perform one command and return the transport result plus the drive's
    /// answer. Implementations must not conflate the two: see
    /// [`ScsiResult::ret`] for why a CHECK CONDITION is `ret == 0` with a
    /// non-zero status.
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult;

    /// True when commands issued here would reach actual hardware.
    ///
    /// Wrappers delegate to their inner backend, because a `RecordingDrive`
    /// around an `SgioDrive` is still a real drive: anything gated on this — a
    /// confirmation prompt, a degraded-state warning — must not be skipped just
    /// because a recorder was asked for. One definition, used by every such
    /// gate, so they cannot disagree about what "real" means.
    ///
    /// In Python this was `is_real_drive()`, which walked `.inner` up to 8 deep
    /// and `isinstance`-checked. A trait method removes the depth limit and the
    /// possibility of a wrapper forgetting to expose `.inner`.
    fn is_real(&self) -> bool {
        false
    }
}

/// No drive at all — reproduces makemkvcon's dummy dispatcher `@0x83A4A0`.
///
/// That function is a one-liner: `return 0xFFFFFFFE`. It is what makes the stock
/// `makemkvcon f --info -f sdf.bin -n` fail with `0xFF04F006`, and it is the
/// baseline our emulator has to match before any positive result is believable.
#[derive(Default)]
pub struct NullDrive;

impl Drive for NullDrive {
    fn name(&self) -> String {
        "null".into()
    }

    fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
        ScsiResult::refused(
            "no drive attached (makemkvcon:0x83A4A0 returns -2 for the dummy drive)",
        )
    }
}

// A boxed backend is itself a backend, so wrappers can hold `Box<dyn Drive>`
// without every call site caring whether it wrapped a box or a value.
//
// The `&mut T` impl matters just as much: a wrapper like `DryRunDrive` is
// generic over what it wraps, and a caller who only has a `&mut dyn Drive`
// (which is most of this crate's consumers, since the backend is chosen at
// runtime) must still be able to wrap it for the duration of a probe WITHOUT
// taking ownership. Without this impl, "run this entry behind an interceptor"
// would require the caller to own the drive -- and the safety wrapper would be
// unusable exactly where it is most needed.
impl<T: Drive + ?Sized> Drive for &mut T {
    fn name(&self) -> String {
        (**self).name()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        (**self).execute(req)
    }
    fn is_real(&self) -> bool {
        (**self).is_real()
    }
}

impl<T: Drive + ?Sized> Drive for Box<T> {
    fn name(&self) -> String {
        (**self).name()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        (**self).execute(req)
    }
    fn is_real(&self) -> bool {
        (**self).is_real()
    }
}
