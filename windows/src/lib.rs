//! Touch ID approved elevation for Windows.
//!
//! An unprivileged caller runs `osudo <command>`. A `LocalSystem` service
//! learns who is asking from the pipe itself, sends the exact command to the
//! pinned Mac, and runs it only after verifying the Mac's signature. The
//! caller is the adversary: nothing it says is trusted beyond being shown to
//! the approver.

pub mod approval;
pub mod command;
pub mod frame;
#[cfg(windows)]
pub mod win;

/// The service's pipe. Only `SYSTEM`, administrators, and the configured
/// accounts can open it, and never from another machine.
pub const PIPE_NAME: &str = r"\\.\pipe\oshioki-elevation";
