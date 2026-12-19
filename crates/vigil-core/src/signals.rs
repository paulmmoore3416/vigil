//! Async-signal-safe SIGTERM/SIGINT/SIGHUP flags for daemons that run plain
//! threads (no async runtime).

use std::sync::atomic::{AtomicBool, Ordering};

/// Set by SIGTERM / SIGINT.
pub static TERMINATE: AtomicBool = AtomicBool::new(false);
/// Set by SIGHUP (reload configuration / rules). Cleared by [`take_reload`].
pub static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    TERMINATE.store(true, Ordering::SeqCst);
}
extern "C" fn on_hup(_: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

/// Install the handlers. Safe to call more than once.
pub fn install() {
    // SAFETY: the handlers only touch atomics, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t);
    }
}

pub fn terminating() -> bool {
    TERMINATE.load(Ordering::SeqCst)
}

/// Returns true once per SIGHUP.
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::SeqCst)
}
