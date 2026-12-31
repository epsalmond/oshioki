//! What the direct Mac route adds to the existing messages.
//!
//! A requester sends the same envelopes it would publish on NATS and gets the
//! same acknowledgements and signed decisions back. These types cover the
//! rest: who may connect, the confirmation that keeps one request to one
//! prompt, and a check that raises no prompt. None of them can approve
//! anything.

use serde::{Deserialize, Serialize};

use crate::{Error, VERSION_V1, decode_base64url};

/// Longest host name accepted in a requester record.
pub const MAX_REQUESTER_HOST_LEN: usize = 255;

/// The public line an operator carries from a host to the Mac. It names the
/// host whose requests the key may send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequesterRecordV1 {
    pub version: u8,
    pub host: String,
    /// X25519 public key, base64url.
    pub requester_key: String,
}

impl RequesterRecordV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION_V1 {
            return Err(Error::InvalidRequest(
                "unsupported requester record version".into(),
            ));
        }
        if self.host.is_empty()
            || self.host.len() > MAX_REQUESTER_HOST_LEN
            || self
                .host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidRequest("invalid requester host name".into()));
        }
        self.key().map(drop)
    }

    pub fn key(&self) -> Result<[u8; 32], Error> {
        decode_base64url(&self.requester_key)?
            .try_into()
            .map_err(|_| Error::InvalidRequest("requester key must be 32 bytes".into()))
    }
}

/// Control messages that exist only on the direct connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DirectControlV1 {
    /// The requester asks whether this route works. Raises no prompt.
    #[serde(rename = "direct_check")]
    Check { version: u8 },
    /// The answer to a check: the host name this requester's key may use.
    #[serde(rename = "direct_ready")]
    Ready { version: u8, host: String },
    /// The agent will not take this request. The requester tries its next
    /// route. `reason` is one of the `REFUSED_*` codes.
    #[serde(rename = "direct_refused")]
    Refused { version: u8, reason: String },
    /// The requester saw the acknowledgement and waits on this route alone.
    /// The agent asks nobody before it arrives.
    #[serde(rename = "direct_commit")]
    Commit { version: u8, request_id: String },
}

/// Too many requests are waiting on the Mac.
pub const REFUSED_BUSY: &str = "busy";
/// The request names another host than the one its key was allowed for.
pub const REFUSED_HOST: &str = "host";
/// The request could not be opened: expired, malformed, or for another device.
pub const REFUSED_REQUEST: &str = "request";
/// The Mac already answered this request, or is answering it elsewhere.
pub const REFUSED_DUPLICATE: &str = "duplicate";
/// This agent does not answer this kind of request.
pub const REFUSED_UNSUPPORTED: &str = "unsupported";

impl DirectControlV1 {
    pub const fn check() -> Self {
        Self::Check {
            version: VERSION_V1,
        }
    }

    pub fn ready(host: &str) -> Self {
        Self::Ready {
            version: VERSION_V1,
            host: host.to_owned(),
        }
    }

    pub fn refused(reason: &str) -> Self {
        Self::Refused {
            version: VERSION_V1,
            reason: reason.to_owned(),
        }
    }

    pub fn commit(request_id: &str) -> Self {
        Self::Commit {
            version: VERSION_V1,
            request_id: request_id.to_owned(),
        }
    }

    /// Reads one message, or `None` when it is something else: an envelope,
    /// an acknowledgement, a decision, or a kind a newer peer added.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let message: Self = serde_json::from_slice(bytes).ok()?;
        let (Self::Check { version }
        | Self::Ready { version, .. }
        | Self::Refused { version, .. }
        | Self::Commit { version, .. }) = &message;
        (*version == VERSION_V1).then_some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AliveV1, encode_base64url};

    fn record(host: &str) -> RequesterRecordV1 {
        RequesterRecordV1 {
            version: 1,
            host: host.into(),
            requester_key: encode_base64url(&[7; 32]),
        }
    }

    #[test]
    fn requester_records_need_a_plain_host_and_a_whole_key() {
        record("build-1").validate().unwrap();
        for host in ["", "two words", "line\nbreak", &"a".repeat(256)] {
            assert!(record(host).validate().is_err(), "{host:?}");
        }
        let mut short = record("build-1");
        short.requester_key = encode_base64url(&[7; 31]);
        assert!(short.validate().is_err());
        let mut newer = record("build-1");
        newer.version = 2;
        assert!(newer.validate().is_err());
    }

    #[test]
    fn control_messages_are_told_apart_from_everything_else() {
        for message in [
            DirectControlV1::check(),
            DirectControlV1::ready("build-1"),
            DirectControlV1::refused(REFUSED_BUSY),
            DirectControlV1::commit("req-1"),
        ] {
            let bytes = serde_json::to_vec(&message).unwrap();
            assert_eq!(DirectControlV1::parse(&bytes), Some(message));
        }
        let alive = serde_json::to_vec(&AliveV1::for_request("req-1")).unwrap();
        for other in [
            alive.as_slice(),
            br#"{"version":1,"request_id":"req-1"}"#,
            br#"{"type":"direct_check","version":2}"#,
            br#"{"type":"direct_later","version":1}"#,
            b"not json",
        ] {
            assert_eq!(DirectControlV1::parse(other), None);
        }
    }
}
