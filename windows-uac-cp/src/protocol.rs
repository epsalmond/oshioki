//! Portable protocol framing and path/desktop checks shared by the
//! Windows Desktop UAC Credential Provider.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Wire version for the local `SYSTEM`-only Credential Provider pipe.
pub const UAC_PIPE_PROTOCOL_VERSION: u8 = 1;

/// Maximum JSON frame payload bytes accepted on the UAC pipe (64 KiB).
pub const MAX_UAC_PIPE_FRAME_BYTES: usize = 64 * 1024;

/// Named pipe served exclusively to `SYSTEM` by `OshiokiElevation`.
#[cfg(debug_assertions)]
pub const UAC_PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\oshioki-uac-dev";
/// Named pipe served exclusively to `SYSTEM` by `OshiokiElevation`.
#[cfg(not(debug_assertions))]
pub const UAC_PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\oshioki-uac";

/// Release CLSID `{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A8}`.
#[cfg(not(debug_assertions))]
pub const CLSID_BYTES: (u32, u16, u16, [u8; 8]) = (
    0x9F4D_6B2A,
    0x7C31,
    0x4E8B,
    [0xA1, 0x02, 0x5E, 0x9C, 0x3D, 0x8F, 0x41, 0xA8],
);

/// Debug CLSID `{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A9}`.
#[cfg(debug_assertions)]
pub const CLSID_BYTES: (u32, u16, u16, [u8; 8]) = (
    0x9F4D_6B2A,
    0x7C31,
    0x4E8B,
    [0xA1, 0x02, 0x5E, 0x9C, 0x3D, 0x8F, 0x41, 0xA9],
);

/// Request sent by `oshioki_uac_cp.dll` inside `consent.exe` when UAC opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacPipeRequest {
    pub version: u8,
    pub session_id: u32,
    pub secure_desktop: bool,
}

/// Decision or status update sent by `OshiokiElevation` over the `SYSTEM` pipe.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UacPipeResponse {
    Status { message: String },
    Approved { username: String, password: String },
    Denied { message: String },
    Unavailable { message: String },
}

impl Drop for UacPipeResponse {
    fn drop(&mut self) {
        if let Self::Approved { username, password } = self {
            username.zeroize();
            password.zeroize();
        }
    }
}

impl std::fmt::Debug for UacPipeResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { message } => formatter
                .debug_struct("Status")
                .field("message", message)
                .finish(),
            Self::Approved { username, .. } => formatter
                .debug_struct("Approved")
                .field("username", username)
                .field("password", &"[redacted]")
                .finish(),
            Self::Denied { message } => formatter
                .debug_struct("Denied")
                .field("message", message)
                .finish(),
            Self::Unavailable { message } => formatter
                .debug_struct("Unavailable")
                .field("message", message)
                .finish(),
        }
    }
}

/// Encodes one length-prefixed JSON frame (4-byte big-endian length + body).
pub fn encode_frame<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let payload =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if payload.len() > MAX_UAC_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UAC pipe frame exceeds limit",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Parses and bounds-checks a 4-byte big-endian frame header.
pub fn decode_frame_len(header: [u8; 4]) -> io::Result<usize> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_UAC_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UAC pipe frame length",
        ));
    }
    Ok(len)
}

/// Writes one length-prefixed JSON frame synchronously.
pub fn write_frame_sync<T: Serialize>(writer: &mut impl Write, value: &T) -> io::Result<()> {
    let mut encoded = encode_frame(value)?;
    let result = writer.write_all(&encoded).and_then(|()| writer.flush());
    encoded.zeroize();
    result
}

/// Reads one length-prefixed JSON frame synchronously.
pub fn read_frame_sync<T: for<'de> Deserialize<'de>>(reader: &mut impl Read) -> io::Result<T> {
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header)?;
    let len = decode_frame_len(header)?;
    let mut payload = vec![0_u8; len];
    let read_result = reader.read_exact(&mut payload);
    if let Err(err) = read_result {
        payload.zeroize();
        return Err(err);
    }
    let parsed = serde_json::from_slice(&payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
    payload.zeroize();
    parsed
}

/// Returns whether `exe_path` matches `%SystemRoot%\System32\consent.exe`
/// case-insensitively after stripping an optional `\\?\` extended path prefix.
pub fn is_consent_exe_path(exe_path: &str, system_root: &str) -> bool {
    let normalized_exe = exe_path.strip_prefix(r"\\?\").unwrap_or(exe_path);
    let normalized_root = system_root
        .strip_prefix(r"\\?\")
        .unwrap_or(system_root)
        .trim_end_matches('\\');
    if normalized_root.is_empty() {
        return false;
    }
    let expected = format!(r"{normalized_root}\System32\consent.exe");
    normalized_exe.eq_ignore_ascii_case(&expected)
}

/// Returns whether the current thread desktop name indicates the UAC secure
/// desktop (`Winlogon`).
pub fn is_secure_desktop_name(name: &str) -> bool {
    name.trim_end_matches('\0').eq_ignore_ascii_case("Winlogon")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uac_pipe_uses_protected_administrators_namespace() {
        assert!(UAC_PIPE_NAME.starts_with(r"\\.\pipe\ProtectedPrefix\Administrators\"));
    }

    #[test]
    fn consent_path_check_is_strict_and_case_insensitive() {
        assert!(is_consent_exe_path(
            r"C:\Windows\System32\consent.exe",
            r"C:\Windows"
        ));
        assert!(is_consent_exe_path(
            r"\\?\c:\WINDOWS\system32\CONSENT.EXE",
            r"C:\Windows\"
        ));
        assert!(!is_consent_exe_path(
            r"C:\Windows\System32\LogonUI.exe",
            r"C:\Windows"
        ));
        assert!(!is_consent_exe_path(
            r"C:\Windows\System32\CredentialUIBroker.exe",
            r"C:\Windows"
        ));
        assert!(!is_consent_exe_path(r"C:\Temp\consent.exe", r"C:\Windows"));
        assert!(!is_consent_exe_path(r"C:\Windows\System32\consent.exe", ""));
    }

    #[test]
    fn secure_desktop_name_matches_winlogon_only() {
        assert!(is_secure_desktop_name("Winlogon"));
        assert!(is_secure_desktop_name("winlogon\0"));
        assert!(!is_secure_desktop_name("Default"));
        assert!(!is_secure_desktop_name(""));
    }

    #[test]
    fn frames_round_trip_and_reject_oversized() {
        let req = UacPipeRequest {
            version: UAC_PIPE_PROTOCOL_VERSION,
            session_id: 2,
            secure_desktop: true,
        };
        let mut buf = Vec::new();
        write_frame_sync(&mut buf, &req).unwrap();
        let decoded: UacPipeRequest = read_frame_sync(&mut buf.as_slice()).unwrap();
        assert_eq!(decoded, req);

        let resp = UacPipeResponse::Approved {
            username: "oshioki-admin".into(),
            password: "secret-ephemeral-value".into(),
        };
        let debug_str = format!("{resp:?}");
        assert!(!debug_str.contains("secret-ephemeral-value"));
        let mut rbuf = Vec::new();
        write_frame_sync(&mut rbuf, &resp).unwrap();
        let decoded_resp: UacPipeResponse = read_frame_sync(&mut rbuf.as_slice()).unwrap();
        assert_eq!(decoded_resp, resp);

        assert!(decode_frame_len(0_u32.to_be_bytes()).is_err());
        let too_big = u32::try_from(MAX_UAC_PIPE_FRAME_BYTES).unwrap() + 1;
        assert!(decode_frame_len(too_big.to_be_bytes()).is_err());
    }
}
