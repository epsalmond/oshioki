use serde::{Deserialize, Serialize};

use crate::{ledger, ledger_view as view};

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    pub fingerprint: String,
    pub entries: Vec<ledger::ActivityEntry>,
    pub settings: view::Settings,
    pub dropped: u64,
    pub unreadable: u64,
    pub dated_ahead: u64,
    pub deletion_paused: bool,
    pub truncated: bool,
}

impl Snapshot {
    pub fn fit(&mut self) {
        let mut available = super::wire::VIEW_LIMIT - 4096;
        let keep = self
            .entries
            .iter()
            .take_while(|entry| {
                let Ok(bytes) = super::wire::measure(entry) else {
                    return false;
                };
                let Some(left) = available.checked_sub(bytes + 1) else {
                    return false;
                };
                available = left;
                true
            })
            .count();
        self.truncated |= keep < self.entries.len();
        self.entries.truncate(keep);
    }

    /// Bound the activity sent to `AppKit` while still showing Connections
    /// from all the receipts that made it into the snapshot.
    #[cfg(any(test, target_os = "macos"))]
    pub fn limit_for_window(&self) -> view::LedgerView {
        // Use the largest measured size whose upper samples stayed near
        // 50 ms. The 500- and 1,000-row updates repeatedly exceeded it.
        const MAX_ROWS: usize = 100;
        const MAX_BYTES: usize = 256 * 1024;
        let mut remaining = MAX_BYTES;
        let keep = self
            .entries
            .iter()
            .take(MAX_ROWS)
            .take_while(|entry| {
                let cost = super::wire::measure(entry).unwrap_or(usize::MAX);
                let Some(left) = remaining.checked_sub(cost) else {
                    return false;
                };
                remaining = left;
                true
            })
            .count();
        self.make_view(keep, true)
    }

    pub fn view(&self) -> view::LedgerView {
        self.make_view(usize::MAX, false)
    }

    fn make_view(&self, activity_limit: usize, window: bool) -> view::LedgerView {
        let facts = view::LedgerFacts {
            this_mac: view::ThisMac {
                name: view::THIS_MAC.to_owned(),
                fingerprint: self.fingerprint.clone(),
            },
            receipts: self.entries.iter().map(receipt).collect(),
            settings: self.settings,
            unsaved: self.dropped,
            unreadable: self.unreadable,
            deletion_paused: self.deletion_paused,
        };
        let mut view = view::LedgerView::unlocked_with_activity_limit(&facts, activity_limit);
        if self.dated_ahead > 0
            && let view::LedgerView::Unlocked(contents) = &mut view
        {
            contents.notices.push(format!(
                "{} saved requests have dates more than a day ahead and are hidden.",
                self.dated_ahead
            ));
        }
        if (self.truncated || activity_limit < self.entries.len())
            && let view::LedgerView::Unlocked(contents) = &mut view
        {
            let notice = if window {
                "Older receipts are not shown. Search covers only the receipts shown here. Run oshioki-agent ui to see more."
            } else {
                "Older receipts are not shown because this history exceeds the viewer limit."
            };
            contents.notices.push(notice.to_owned());
        }
        view
    }
}

fn receipt(entry: &ledger::ActivityEntry) -> view::ReceiptFacts {
    let receipt = &entry.receipt;
    let outcome = match receipt.outcome {
        ledger::ReceiptOutcome::Signed(decision) => view::Outcome::Signed(match decision {
            ledger::Decision::Approve => view::Decision::Approve,
            ledger::Decision::Deny => view::Decision::Deny,
            ledger::Decision::Authenticate => view::Decision::Authenticate,
        }),
        ledger::ReceiptOutcome::Dismissed => view::Outcome::Dismissed,
        ledger::ReceiptOutcome::Expired => view::Outcome::Expired,
        ledger::ReceiptOutcome::NoDecision => view::Outcome::NoDecision,
    };
    view::ReceiptFacts {
        id: receipt.key.view_id(),
        at: view::Moment {
            unix: receipt.at,
            offset_seconds: 0,
            zone: "UTC",
        },
        service: match receipt.lane {
            ledger::Lane::Command => view::Service::Command,
            ledger::Lane::Authentication => view::Service::Authentication,
        },
        pam_service: receipt.service.clone(),
        host: receipt.host.clone(),
        requester: account(&receipt.requester),
        target: account(&receipt.target),
        outcome,
        delivery: match entry.delivery {
            ledger::Delivery::Sent => view::Delivery::Sent,
            ledger::Delivery::Failed => view::Delivery::Failed,
            ledger::Delivery::NotRecorded => view::Delivery::NotRecorded,
        },
        transport: match receipt.transport {
            ledger::Transport::Socket => view::Transport::Socket,
            ledger::Transport::Nats => view::Transport::Nats,
        },
        executable: match &receipt.executable {
            ledger::Executable::Resolved(path) => view::Executable::Resolved(path.clone()),
            ledger::Executable::AsTyped(word) => view::Executable::AsTyped(word.clone()),
            ledger::Executable::NotKnown => view::Executable::NotKnown,
        },
        captured: receipt
            .captured
            .as_ref()
            .map(|captured| view::CapturedCommand {
                argv: captured.argv.clone(),
                cwd: captured.cwd.clone(),
            }),
        recipients: receipt.recipients.clone(),
    }
}

fn account(account: &ledger::Account) -> view::Account {
    view::Account {
        name: account.name.clone(),
        uid: account.uid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiting_window_activity_keeps_connections_from_older_receipts() {
        let model = Snapshot {
            fingerprint: "local".into(),
            entries: (0..1_001)
                .rev()
                .map(|index| {
                    let account = ledger::Account {
                        name: None,
                        uid: 501,
                    };
                    ledger::ActivityEntry {
                        receipt: ledger::Receipt {
                            key: ledger::ClaimKey::new(
                                ledger::Lane::Command,
                                &index.to_string(),
                                &[0; 32],
                            ),
                            at: index,
                            lane: ledger::Lane::Command,
                            service: None,
                            host: if index == 0 { "older" } else { "recent" }.into(),
                            requester: account.clone(),
                            target: account,
                            outcome: ledger::ReceiptOutcome::NoDecision,
                            transport: ledger::Transport::Socket,
                            executable: ledger::Executable::NotKnown,
                            recipients: vec!["local".into()],
                            captured: None,
                        },
                        delivery: ledger::Delivery::NotRecorded,
                    }
                })
                .collect(),
            settings: view::Settings::default(),
            dropped: 0,
            unreadable: 0,
            dated_ahead: 0,
            deletion_paused: false,
            truncated: false,
        };
        let view::LedgerView::Unlocked(window) = model.limit_for_window() else {
            panic!("expected unlocked view")
        };
        assert_eq!(window.activity.receipts.len(), 100);
        assert!(
            window
                .connections
                .hosts
                .iter()
                .any(|host| host.name == "older")
        );
        assert!(
            window.notices.iter().any(
                |note| note.contains("Search covers only") && note.contains("oshioki-agent ui")
            )
        );
        let view::LedgerView::Unlocked(terminal) = model.view() else {
            panic!("expected unlocked terminal view")
        };
        assert_eq!(terminal.activity.receipts.len(), 1_001);
        assert!(
            window
                .activity
                .receipts
                .iter()
                .zip(&terminal.activity.receipts)
                .all(|(window, terminal)| window.id == terminal.id)
        );
    }

    #[test]
    fn live_facts_use_the_shared_escaped_receipt_and_host_views() {
        let account = ledger::Account {
            name: None,
            uid: 501,
        };
        let model = Snapshot {
            fingerprint: "local-device".into(),
            entries: vec![ledger::ActivityEntry {
                receipt: ledger::Receipt {
                    key: ledger::ClaimKey::new(ledger::Lane::Authentication, "id", &[0; 32]),
                    at: 1_766_660_400,
                    lane: ledger::Lane::Authentication,
                    service: Some("sudo".into()),
                    host: "host\x1b[2J".into(),
                    requester: account.clone(),
                    target: account,
                    outcome: ledger::ReceiptOutcome::Signed(ledger::Decision::Authenticate),
                    transport: ledger::Transport::Socket,
                    executable: ledger::Executable::NotKnown,
                    recipients: vec!["local-device".into(), "remote-device".into()],
                    captured: None,
                },
                delivery: ledger::Delivery::Sent,
            }],
            settings: view::Settings::default(),
            dropped: 0,
            unreadable: 0,
            dated_ahead: 1,
            deletion_paused: false,
            truncated: false,
        };
        let view::LedgerView::Unlocked(contents) = model.view() else {
            panic!("snapshot remained locked")
        };
        assert_eq!(contents.activity.receipts.len(), 1);
        assert_eq!(contents.connections.hosts.len(), 1);
        assert!(!contents.connections.hosts[0].name.contains('\x1b'));
        assert!(
            contents
                .notices
                .iter()
                .any(|notice| notice.contains("dates more than a day ahead"))
        );
    }
}
