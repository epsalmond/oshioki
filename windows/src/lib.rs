//! A Windows requester and `LocalSystem` service. No caller-provided identity,
//! environment or working directory participates in privileged execution.

pub mod approval;
pub mod command;
pub mod enrollment;
pub mod frame;
pub mod uac_admin;
pub mod uac_context;
pub mod uac_etw;
pub mod uac_service;
#[cfg(windows)]
pub mod win;

// Keep debug installs, test traffic and disposable enrollments separate from
// an installed release. Neither build accepts path or service-name overrides.
#[cfg(debug_assertions)]
pub const SERVICE_NAME: &str = "OshiokiElevationDev";
#[cfg(not(debug_assertions))]
pub const SERVICE_NAME: &str = "OshiokiElevation";
#[cfg(debug_assertions)]
pub const STATE_NAME: &str = "OshiokiDev";
#[cfg(not(debug_assertions))]
pub const STATE_NAME: &str = "Oshioki";
#[cfg(debug_assertions)]
pub const PIPE_NAME: &str = r"\\.\pipe\oshioki-elevation-dev";
#[cfg(not(debug_assertions))]
pub const PIPE_NAME: &str = r"\\.\pipe\oshioki-elevation";
#[cfg(debug_assertions)]
pub const UAC_PIPE_NAME: &str = r"\\.\pipe\oshioki-uac-dev";
#[cfg(not(debug_assertions))]
pub const UAC_PIPE_NAME: &str = r"\\.\pipe\oshioki-uac";
