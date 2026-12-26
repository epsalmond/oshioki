//! The terminal Ledger client and agent-side session.

use std::path::Path;

#[cfg(target_os = "macos")]
mod client;
#[cfg(target_os = "macos")]
mod inspect;
#[cfg(target_os = "macos")]
mod mac_window;
#[cfg(any(target_os = "macos", test))]
mod window_host;
#[cfg(target_os = "macos")]
pub use mac_window::{WindowTask, start as start_window};

#[cfg(any(target_os = "macos", test))]
mod policy;
#[cfg(any(target_os = "macos", test))]
mod server;
#[cfg(any(target_os = "macos", test))]
mod session;
#[cfg(any(target_os = "macos", test))]
mod snapshot;
#[cfg(any(target_os = "macos", test))]
mod wire;

#[cfg(target_os = "macos")]
pub use server::serve;
#[cfg(target_os = "macos")]
pub use session::Agent;

#[cfg(any(target_os = "macos", test))]
fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(target_os = "macos")]
pub const SOCKET: &str = "ledger.sock";

pub fn run(identity_path: &Path) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        client::run(identity_path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = identity_path;
        anyhow::bail!("Ledger needs a Mac agent with a Secure Enclave identity")
    }
}

#[cfg(all(test, not(target_os = "macos")))]
#[test]
fn linux_ui_explains_why_history_cannot_be_unlocked() {
    let error = run(Path::new("/unused/agent.json")).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Mac agent with a Secure Enclave identity")
    );
}
