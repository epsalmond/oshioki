//! What happened to one request on this device.
//!
//! The approval lanes publish either a signed decision or nothing. These types
//! keep the reasons for "nothing" apart, for the Ledger only: they change
//! neither what is published nor how a claim is answered.

use anyhow::Result;
use oshioki_protocol::{AuthDecisionV1, DecisionV1, UacDecisionV1};
use serde::{Deserialize, Serialize};

use crate::touchid::Outcome;

/// How deciding one request ended.
#[derive(Debug, PartialEq, Eq)]
pub enum LocalOutcome<T> {
    /// This device signed an answer, which may be a denial.
    Signed(T),
    /// A configured safety filter auto-denied the request without Touch ID.
    AutoDenied(T),
    /// The prompt was dismissed. macOS reports a sheet the system took down
    /// the same way, so this can include one nobody touched.
    Dismissed,
    /// The deadline passed first.
    Expired,
    /// No decision was reached: the key would not sign, or this device may
    /// not answer the request.
    Failed,
    /// A handoff ended without explicit review.
    Unreviewed,
}

impl<T> LocalOutcome<T> {
    /// Maps a Touch ID prompt's result. An error here is a key or prompt that
    /// did not work, never a refusal.
    pub fn from_prompt(result: Result<Outcome<T>>) -> Self {
        match result {
            Ok(Outcome::Approved(value)) => Self::Signed(value),
            Ok(Outcome::Denied | Outcome::ExplicitlyDenied) => Self::Dismissed,
            Ok(Outcome::Expired) => Self::Expired,
            Ok(Outcome::Unreviewed) => Self::Unreviewed,
            Err(_) => Self::Failed,
        }
    }

    /// The answer to publish, if there is one.
    pub fn into_signed(self) -> Option<T> {
        match self {
            Self::Signed(value) | Self::AutoDenied(value) => Some(value),
            Self::Dismissed | Self::Expired | Self::Failed | Self::Unreviewed => None,
        }
    }

    fn receipt(&self, decision: impl FnOnce(&T) -> Decision) -> ReceiptOutcome {
        match self {
            Self::Signed(value) => ReceiptOutcome::Signed(decision(value)),
            Self::AutoDenied(_) => ReceiptOutcome::AutoDenied,
            Self::Dismissed => ReceiptOutcome::Dismissed,
            Self::Expired => ReceiptOutcome::Expired,
            Self::Failed | Self::Unreviewed => ReceiptOutcome::NoDecision,
        }
    }
}

/// What a signature said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Deny,
    Authenticate,
}

/// The outcome a receipt stores. None of these says the command ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Signed(Decision),
    AutoDenied,
    Dismissed,
    Expired,
    NoDecision,
}

impl ReceiptOutcome {
    /// The words both viewers show.
    pub fn label(self) -> &'static str {
        match self {
            Self::Signed(_) => "Signed here",
            Self::AutoDenied => "Auto-denied",
            Self::Dismissed => "Dismissed here",
            Self::Expired => "Expired",
            Self::NoDecision => "No decision",
        }
    }

    /// Whether this outcome replaces an earlier one for the same claim.
    ///
    /// An owner that died is replaced by the one that took over, whichever
    /// was written first. A signature is never hidden by a later replay.
    pub(super) fn replaces(self, earlier: Self) -> bool {
        self.rank() >= earlier.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Self::NoDecision => 0,
            Self::Dismissed | Self::Expired => 1,
            Self::Signed(_) | Self::AutoDenied => 2,
        }
    }
}

impl From<&LocalOutcome<DecisionV1>> for ReceiptOutcome {
    fn from(outcome: &LocalOutcome<DecisionV1>) -> Self {
        outcome.receipt(|decision| match decision {
            DecisionV1::Approve(_) | DecisionV1::ApproveNative(_) => Decision::Approve,
            DecisionV1::Deny(_) | DecisionV1::FilterDeny(_) => Decision::Deny,
        })
    }
}

impl From<&LocalOutcome<AuthDecisionV1>> for ReceiptOutcome {
    fn from(outcome: &LocalOutcome<AuthDecisionV1>) -> Self {
        outcome.receipt(|_| Decision::Authenticate)
    }
}

impl From<&LocalOutcome<UacDecisionV1>> for ReceiptOutcome {
    fn from(outcome: &LocalOutcome<UacDecisionV1>) -> Self {
        outcome.receipt(|decision| match decision {
            UacDecisionV1::ApproveNative(_) | UacDecisionV1::ApproveWebauthn(_) => {
                Decision::Approve
            }
            UacDecisionV1::Deny(_) => Decision::Deny,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, LocalOutcome, ReceiptOutcome};
    use crate::touchid::Outcome;

    #[test]
    fn every_prompt_result_has_its_own_outcome() {
        assert_eq!(
            LocalOutcome::from_prompt(Ok(Outcome::Approved(7))),
            LocalOutcome::Signed(7)
        );
        assert_eq!(
            LocalOutcome::<u8>::from_prompt(Ok(Outcome::Denied)),
            LocalOutcome::Dismissed
        );
        assert_eq!(
            LocalOutcome::<u8>::from_prompt(Ok(Outcome::Expired)),
            LocalOutcome::Expired
        );
        assert_eq!(
            LocalOutcome::<u8>::from_prompt(Err(anyhow::anyhow!("the enclave refused"))),
            LocalOutcome::Failed
        );
    }

    #[test]
    fn only_a_signature_is_published() {
        assert_eq!(LocalOutcome::Signed(7).into_signed(), Some(7));
        for outcome in [
            LocalOutcome::<u8>::Dismissed,
            LocalOutcome::Expired,
            LocalOutcome::Failed,
        ] {
            assert_eq!(outcome.into_signed(), None);
        }
    }

    #[test]
    fn a_signed_denial_is_signed_here() {
        let denial = oshioki_protocol::DecisionV1::Deny(oshioki_protocol::DenyV1 {
            version: 1,
            request_id: "req-1".into(),
            device_fingerprint: "fingerprint".into(),
            signature: None,
        });
        let outcome = ReceiptOutcome::from(&LocalOutcome::Signed(denial));
        assert_eq!(outcome, ReceiptOutcome::Signed(Decision::Deny));
        assert_eq!(outcome.label(), "Signed here");
    }

    #[test]
    fn a_decision_outranks_an_abandoned_owner_in_either_order() {
        let signed = ReceiptOutcome::Signed(Decision::Approve);
        assert!(signed.replaces(ReceiptOutcome::NoDecision));
        assert!(ReceiptOutcome::Dismissed.replaces(ReceiptOutcome::NoDecision));
        assert!(!ReceiptOutcome::NoDecision.replaces(ReceiptOutcome::Expired));
        assert!(!ReceiptOutcome::Dismissed.replaces(signed));
    }
}
