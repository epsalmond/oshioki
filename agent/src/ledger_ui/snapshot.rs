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
        const MAX_ROWS: usize = 1_000;
        const MAX_BYTES: usize = 4 * 1024 * 1024;
        const MAX_HOSTS: usize = 32;
        const MAX_DEVICES_PER_HOST: usize = 16;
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
        let keep = keep.max(usize::from(!self.entries.is_empty()));
        let mut view = self.make_view(keep, true);
        if let view::LedgerView::Unlocked(contents) = &mut view {
            let connections = &mut contents.connections;
            let mut omitted = connections.hosts.len() > MAX_HOSTS;
            connections.hosts.truncate(MAX_HOSTS);
            for host in &mut connections.hosts {
                omitted |= host.devices.len() > MAX_DEVICES_PER_HOST;
                host.devices.truncate(MAX_DEVICES_PER_HOST);
            }
            if omitted {
                connections.note.push_str(
                    " Some hosts or devices aren’t shown here. Run oshioki-agent ui to see more.",
                );
            }
        }
        view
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
                "The window shows up to 1,000 recent receipts. Older receipts are hidden. Search covers only the receipts shown here. Run oshioki-agent ui to see more."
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
        ledger::ReceiptOutcome::AutoDenied => view::Outcome::AutoDenied,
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
            ledger::Lane::WindowsUac => view::Service::WindowsUac,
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
            ledger::Transport::Direct => view::Transport::Direct,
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
        edit: receipt.edit.as_ref().map(|edit| view::EditReceipt {
            file_count: edit.file_count,
            editor: edit.editor.clone(),
            targets: edit.targets.clone(),
        }),
        uac: receipt.uac.as_ref().map(|uac| view::UacReceipt {
            publisher: uac.publisher.clone(),
            application: uac.application.clone(),
        }),
        agent_reason: receipt.agent_reason.clone(),
        origin: receipt
            .origin
            .as_ref()
            .map(|origin| (origin.kind.clone(), origin.target.clone())),
        filter: receipt.filter.as_ref().map(|filter| view::FilterFacts {
            filter_name: filter.filter_name.clone(),
            verdict_label: filter.verdict.label(),
            summary: filter.summary.clone(),
            feedback: filter.feedback.clone(),
            signals: filter
                .signals
                .iter()
                .map(|signal| (signal.label.clone(), signal.value.clone()))
                .collect(),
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

    fn populated() -> Snapshot {
        Snapshot {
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
                            captured: Some(ledger::CapturedCommand {
                                argv: vec![
                                    "/opt/homebrew/bin/rsync".into(),
                                    "-a".into(),
                                    if index % 5 == 0 {
                                        format!(
                                            "--filter={}",
                                            "exclude cache/artifacts/dependency/ ".repeat(100)
                                        )
                                    } else {
                                        "--checksum".into()
                                    },
                                    "releases/".into(),
                                    "/srv/backup/releases/".into(),
                                ],
                                cwd: Some("/Users/operator/projects/deployment".into()),
                            }),
                            edit: None,
                            uac: None,
                            agent_reason: None,
                            origin: None,
                            filter: None,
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
        }
    }

    #[test]
    fn limiting_window_activity_keeps_connections_from_older_receipts() {
        let model = populated();
        let view::LedgerView::Unlocked(window) = model.limit_for_window() else {
            panic!("expected unlocked view")
        };
        assert_eq!(window.activity.receipts.len(), 1_000);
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
    fn window_keeps_an_oversized_newest_receipt() {
        let mut model = populated();
        model.entries.truncate(2);
        model.entries[0].receipt.captured.as_mut().unwrap().argv[1] =
            "long argument".repeat(1_000_000);
        let expected = model.entries[0].receipt.key.view_id();
        let view::LedgerView::Unlocked(window) = model.limit_for_window() else {
            panic!("expected unlocked view")
        };
        assert_eq!(window.activity.receipts.len(), 1);
        assert_eq!(window.activity.receipts[0].id, expected);
        assert!(
            window
                .notices
                .iter()
                .any(|notice| notice.contains("Older receipts"))
        );
    }

    #[test]
    fn window_bounds_connections_and_explains_the_omissions() {
        let mut model = populated();
        model.entries.truncate(50);
        for (index, entry) in model.entries.iter_mut().enumerate() {
            entry.receipt.host = format!("host-{index:02}");
            entry
                .receipt
                .recipients
                .extend((0..50).map(|id| format!("device-{id:02}")));
        }
        let view::LedgerView::Unlocked(window) = model.limit_for_window() else {
            panic!("expected unlocked view")
        };
        assert_eq!(window.connections.hosts.len(), 32);
        assert!(window.connections.note.contains("Some hosts or devices"));
        for (index, host) in window.connections.hosts.iter().enumerate() {
            assert_eq!(host.name, format!("host-{index:02}"));
            assert_eq!(host.devices.len(), 16);
            assert_eq!(host.devices[0].name, view::THIS_MAC);
        }
        let view::LedgerView::Unlocked(terminal) = model.view() else {
            panic!("expected unlocked view")
        };
        assert_eq!(terminal.connections.hosts.len(), 50);
        assert_eq!(terminal.connections.hosts[0].devices.len(), 51);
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
                    edit: None,
                    uac: None,
                    agent_reason: None,
                    origin: None,
                    filter: None,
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
