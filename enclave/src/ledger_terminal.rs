//! Safe wrappers for the agent's macOS terminal evidence.

#![allow(unsafe_code)]
use std::{
    ffi::CStr,
    os::{
        fd::{AsFd, AsRawFd as _},
        unix::ffi::OsStrExt as _,
    },
    path::PathBuf,
};

const PATH_CAPACITY: usize = 4096;

#[repr(C)]
struct NativeProcess {
    started_sec: u64,
    started_usec: u64,
    parent: i32,
    uid: u32,
    gui: i32,
    tty: i32,
    executable: [std::ffi::c_char; PATH_CAPACITY],
}

unsafe extern "C" {
    fn oshioki_ledger_terminal(pid: i32, path: *mut std::ffi::c_char, len: usize) -> bool;
    fn oshioki_ledger_process(pid: i32, result: *mut NativeProcess) -> bool;
    fn oshioki_ledger_peer_version(fd: i32, pid: i32, version: *mut u32) -> bool;
    fn oshioki_ledger_console_active() -> bool;
    fn oshioki_ledger_console(fd: i32, pid: i32) -> bool;
    fn oshioki_ledger_frontmost() -> i32;
    fn oshioki_ledger_rex_server(pid: i32) -> bool;
    fn oshioki_ledger_apple_terminal(pid: i32) -> bool;
    fn oshioki_ledger_rex_frontmost() -> bool;
    fn oshioki_ledger_sleep_ticks() -> u64;
    fn oshioki_ledger_tmux_socket(pid: i32, path: *mut std::ffi::c_char, len: usize) -> bool;
}

pub struct Process {
    pub started: (u64, u64),
    pub parent: i32,
    pub uid: u32,
    pub gui: bool,
    pub tty: Option<i32>,
    pub executable: PathBuf,
}

pub fn process(pid: i32) -> Option<Process> {
    let mut raw = NativeProcess {
        started_sec: 0,
        started_usec: 0,
        parent: 0,
        uid: 0,
        gui: 0,
        tty: -1,
        executable: [0; PATH_CAPACITY],
    };
    // SAFETY: raw has the C struct's layout and is writable for the whole call.
    if !unsafe { oshioki_ledger_process(pid, &raw mut raw) } {
        return None;
    }
    Some(Process {
        started: (raw.started_sec, raw.started_usec),
        parent: raw.parent,
        uid: raw.uid,
        gui: raw.gui != 0,
        tty: (raw.tty != -1).then_some(raw.tty),
        executable: path(&raw.executable)?,
    })
}

fn path(buffer: &[std::ffi::c_char; PATH_CAPACITY]) -> Option<PathBuf> {
    // SAFETY: the C helpers initialize the path and stop at the buffer's
    // bound. The final byte is zero in a successful, terminated result.
    if buffer[PATH_CAPACITY - 1] != 0 || buffer[0] == 0 {
        return None;
    }
    let name = unsafe { CStr::from_ptr(buffer.as_ptr()) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())))
}

pub fn controlling_terminal(pid: i32) -> Option<PathBuf> {
    let mut buffer = [0; PATH_CAPACITY];
    // SAFETY: the buffer is writable for the advertised length.
    unsafe { oshioki_ledger_terminal(pid, buffer.as_mut_ptr(), buffer.len()) }
        .then(|| path(&buffer))
        .flatten()
}

pub fn tmux_socket(pid: i32) -> Option<PathBuf> {
    let mut buffer = [0; PATH_CAPACITY];
    // SAFETY: the buffer is writable for the advertised length.
    unsafe { oshioki_ledger_tmux_socket(pid, buffer.as_mut_ptr(), buffer.len()) }
        .then(|| path(&buffer))
        .flatten()
}

pub fn peer_version(socket: &impl AsFd, pid: i32) -> Option<u32> {
    let mut version = 0;
    // SAFETY: the descriptor is borrowed and version is writable for the call.
    unsafe { oshioki_ledger_peer_version(socket.as_fd().as_raw_fd(), pid, &raw mut version) }
        .then_some(version)
}

pub fn console_active() -> bool {
    // SAFETY: reads the console session dictionary for this process.
    unsafe { oshioki_ledger_console_active() }
}

pub fn console_peer(socket: &impl AsFd, pid: i32) -> bool {
    // SAFETY: the borrowed descriptor stays open for the duration of the call.
    unsafe { oshioki_ledger_console(socket.as_fd().as_raw_fd(), pid) }
}

pub fn frontmost() -> i32 {
    // SAFETY: the function takes no arguments and returns a PID or zero.
    unsafe { oshioki_ledger_frontmost() }
}

pub fn rex_server(pid: i32, observed: &Process) -> bool {
    // SAFETY: the native check resolves the PID's audit token and checks its code signature.
    (unsafe { oshioki_ledger_rex_server(pid) })
        && process(pid).is_some_and(|current| {
            current.started == observed.started
                && current.parent == observed.parent
                && current.uid == observed.uid
                && current.tty == observed.tty
                && current.executable == observed.executable
        })
}

pub fn rex_frontmost() -> bool {
    // SAFETY: the native check gets the frontmost application and verifies its code signature.
    unsafe { oshioki_ledger_rex_frontmost() }
}

pub fn apple_terminal(pid: i32) -> bool {
    // SAFETY: the native check binds signature verification to the running process's audit token.
    unsafe { oshioki_ledger_apple_terminal(pid) }
}

pub fn sleep_ticks() -> u64 {
    // SAFETY: the function takes no arguments and returns a counter.
    unsafe { oshioki_ledger_sleep_ticks() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn a_process_whose_input_and_output_are_pipes_has_no_admissible_terminal() {
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let observed = process(pid).unwrap();
        assert!(controlling_terminal(pid).is_none());
        assert!(!rex_server(pid, &observed));
        child.stdin.take();
        assert!(child.wait().unwrap().success());
    }
}
