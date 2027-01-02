//! Interactive prototype of the Mac Ledger, on invented data.
//!
//! The window and menu bar item are the shipping interface. A separate panel
//! marked as a prototype simulates Touch ID and arriving requests. Nothing
//! here asks for a real touch, reads a key, or saves anything.
//!
//! ```text
//! cargo run -p oshioki-agent --example ledger_window [-- SCENARIO]
//! cargo run -p oshioki-agent --example ledger_window -- --list
//! cargo run -p oshioki-agent --example ledger_window -- --render DIRECTORY
//! ```

#[cfg(target_os = "macos")]
mod ledger_scenarios;

#[cfg(not(target_os = "macos"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the Ledger window prototype requires macOS");
}

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    use ledger_scenarios::Scenario;

    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let arguments: Vec<_> = arguments
        .iter()
        .map(|argument| argument.to_str().unwrap_or_default())
        .collect();
    match arguments[..] {
        ["--list"] => {
            for scenario in Scenario::ALL {
                println!("{:20}{}", scenario.name(), scenario.title());
            }
            Ok(())
        }
        ["--render", directory] => pictures::render(std::path::Path::new(directory)),
        [] => oshioki_enclave::run_app(|| interactive::run(Scenario::Everyday)),
        [name] if Scenario::from_name(name).is_some() => {
            let scenario = Scenario::from_name(name).unwrap_or(Scenario::Everyday);
            oshioki_enclave::run_app(move || interactive::run(scenario))
        }
        _ => anyhow::bail!("usage: ledger_window [SCENARIO | --list | --render DIRECTORY]"),
    }
}

#[cfg(target_os = "macos")]
mod interactive {
    use std::sync::mpsc;

    use anyhow::{Result, ensure};
    use oshioki_agent::{
        ledger_view::{Decision, LedgerView, Outcome, Refusal},
        ledger_window::{LedgerWindow, Request, UnlockAttempt},
    };
    use oshioki_enclave::{PrototypeButton, PrototypeControls, PrototypeGroup};

    use super::ledger_scenarios::{Event, Prototype, Scenario};

    pub const TITLE: &str = "Oshioki prototype controls";
    pub const SUBTITLE: &str =
        " PROTOTYPE. Not part of Oshioki. Everything is simulated: sample data, no Touch ID.";

    #[derive(Clone, Copy)]
    enum Control {
        Simulate(Event),
        /// The success of an unlock the user has since left.
        LateTouch,
        TerminalTouch,
        Load(Scenario),
    }

    type Choice = (&'static str, char, Control);

    fn controls() -> Vec<(&'static str, Vec<Choice>)> {
        use Control::{LateTouch, Load, Simulate, TerminalTouch};
        let refuse = |refusal| Simulate(Event::TouchRefused(refusal));
        let end = |outcome| Simulate(Event::RequestEnds(outcome));
        vec![
            (
                "While Oshioki waits for Touch ID",
                vec![
                    ("Accept the touch", 't', Simulate(Event::TouchAccepted)),
                    ("Cancel", 'c', refuse(Refusal::Cancelled)),
                    ("Wrong finger", 'w', refuse(Refusal::Failed)),
                    ("Time out", 'o', refuse(Refusal::TimedOut)),
                    ("No sensor", 'n', refuse(Refusal::TouchIdUnavailable)),
                    ("Open in a terminal", 'm', refuse(Refusal::OtherViewer)),
                    ("Another prompt open", 'p', refuse(Refusal::OtherPrompt)),
                    ("Storage fault", 'f', refuse(Refusal::Unavailable)),
                ],
            ),
            (
                "Outside Oshioki",
                vec![
                    (
                        "A request arrives",
                        'r',
                        Simulate(Event::RequestArrives { soon: false }),
                    ),
                    (
                        "A request arrives after an unlock",
                        'j',
                        Simulate(Event::RequestArrives { soon: true }),
                    ),
                    ("Preview terminal Touch ID", 'h', TerminalTouch),
                    ("A late touch arrives", 'g', LateTouch),
                    ("Idle, sleep or screen lock", 'l', Simulate(Event::Relock)),
                ],
            ),
            (
                "In the simulated approval window",
                vec![
                    ("Review request", 'v', Simulate(Event::ReviewRequest)),
                    ("Skip request", 'k', Simulate(Event::SkipRequest)),
                    ("Approve", 'a', end(Outcome::Signed(Decision::Approve))),
                    ("Sign a denial", 'd', end(Outcome::Signed(Decision::Deny))),
                    ("Dismiss", 'x', end(Outcome::Dismissed)),
                    ("Let it expire", 'e', end(Outcome::Expired)),
                ],
            ),
            (
                "Sample history",
                Scenario::ALL
                    .into_iter()
                    .zip('1'..)
                    .map(|(scenario, key)| (scenario.title(), key, Load(scenario)))
                    .collect(),
            ),
        ]
    }

    pub fn groups() -> Vec<PrototypeGroup> {
        controls()
            .into_iter()
            .map(|(title, choices)| PrototypeGroup {
                title,
                buttons: choices
                    .into_iter()
                    .map(|(label, key, _)| PrototypeButton { label, key })
                    .collect(),
            })
            .collect()
    }

    /// What is being simulated, and which controls do something now.
    pub fn status(prototype: &Prototype, last: bool, dropped: bool) -> (String, Vec<bool>) {
        let text = if dropped {
            "The late touch was ignored. Oshioki stayed as it was."
        } else {
            match prototype.view() {
                LedgerView::Locked => "Locked. Click # in the menu bar, or Unlock in the window.",
                LedgerView::Unlocking => "Simulated Touch ID prompt. Choose how it ends.",
                LedgerView::Unlocked(_) => {
                    "Unlocked. Clicking another app or closing the window locks it."
                }
                LedgerView::Handoff(_) => "Review the waiting requests or let them open shortly.",
                LedgerView::ApprovalWaiting => {
                    "A simulated approval is on screen. Choose how it ends."
                }
                LedgerView::Refused(_) => "The unlock was refused. Try again in the window.",
                LedgerView::Unreadable => {
                    "The history key no longer works. Reset it in the window."
                }
            }
        };
        let idle = !prototype.approval_is_live() && !prototype.review_is_waiting();
        let enabled = controls()
            .into_iter()
            .flat_map(|(_, choices)| choices)
            .map(|(_, _, control)| match control {
                Control::Simulate(event) => match event {
                    Event::TouchAccepted | Event::TouchRefused(_) => prototype.unlock_is_waiting(),
                    Event::RequestArrives { .. } => !prototype.approval_is_live(),
                    Event::ReviewRequest | Event::SkipRequest => prototype.review_is_waiting(),
                    Event::RequestEnds(_) => prototype.approval_is_live(),
                    Event::Relock => prototype.is_unlocked() || prototype.unlock_is_waiting(),
                },
                Control::LateTouch => {
                    last && !prototype.is_unlocked() && !prototype.unlock_is_waiting()
                }
                Control::Load(_) => idle,
                Control::TerminalTouch => true,
            })
            .collect();
        (text.to_owned(), enabled)
    }

    enum Input {
        Window(Request),
        Pressed(Option<usize>),
    }

    struct PrototypePreferencesHost;

    impl oshioki_enclave::PreferencesHost for PrototypePreferencesHost {
        fn load_json(&self) -> String {
            r#"{"provider_code":0,"default_policy_code":2,"name":"jev","endpoint":"https://api.typesafe.ai/v1/systemone","model":"jev-latest","api_key_ref":"keychain:oshioki-filter-jev","api_key_stored":true,"command_line":"","timeout_ms_text":"4000","block_deny_text":"0.75","injection_deny_text":"0.70","reason_mismatch_deny_text":"0.20","prompt":"","hosts_text":"prod-api = auto_deny, prod-api-ssh\nbuild-01 = annotate, build-01","openers_enabled":true,"rex_status":"Built-in Rex opener: detected (/opt/homebrew/bin/rex); remote hosts require an opener_host above","openers_json":"{}"}"#.to_owned()
        }

        fn save_json(&self, _form_json: &str, _api_key: &str) -> String {
            "Saved and signed safety filter & openers configuration (simulated).".to_owned()
        }

        fn test_json(&self, _form_json: &str, _api_key: &str) -> String {
            "Routine (142 ms): Scoped command consistent with stated intent. Risk: routine (97%), Matches reason: 99%.".to_owned()
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn run(scenario: Scenario) -> Result<()> {
        ensure!(oshioki_enclave::app_running(), "AppKit could not start");
        oshioki_enclave::install_preferences(PrototypePreferencesHost);
        let (send, inputs) = mpsc::channel();
        let pressed = send.clone();
        // Neither handler waits: approvals would share this thread.
        let window = LedgerWindow::install(move |request| {
            let _ = send.send(Input::Window(request));
        })?;
        let panel = PrototypeControls::open(TITLE, SUBTITLE, groups(), move |button| {
            let _ = pressed.send(Input::Pressed(button));
        })?;
        let controls: Vec<_> = controls()
            .into_iter()
            .flat_map(|(_, choices)| choices)
            .map(|(_, _, control)| control)
            .collect();
        let mut prototype = Prototype::new(scenario);
        // The unlock being answered, and the last one, for the late touch.
        let mut attempt: Option<UnlockAttempt> = None;
        let mut last = None;
        let mut revision = 0u64;
        let (text, enabled) = status(&prototype, false, false);
        panel.update(text, enabled);
        println!("Showing sample data. Close the controls or press Command-Q to quit.");
        // Running this program is the user's request to see the window.
        window.open();
        loop {
            let mut dropped = false;
            let input = match prototype.wait_for_review() {
                Some(wait) => match inputs.recv_timeout(wait) {
                    Ok(input) => Some(input),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                },
                None => match inputs.recv() {
                    Ok(input) => Some(input),
                    Err(_) => break,
                },
            };
            if let Some(input) = input {
                match input {
                    Input::Window(Request::Opened) => {
                        window.ready_to_unlock();
                        continue;
                    }
                    Input::Window(Request::InstallFailed) => {
                        anyhow::bail!("Ledger window unavailable")
                    }
                    Input::Window(Request::Handoff { token, skip }) => {
                        if token == revision && prototype.review_is_waiting() {
                            prototype.event(if skip {
                                Event::SkipRequest
                            } else {
                                Event::ReviewRequest
                            });
                        }
                    }
                    Input::Window(
                        Request::Active | Request::ApprovalClosed | Request::Preferences,
                    ) => continue,
                    Input::Window(Request::Unlock(new)) => {
                        attempt = Some(new);
                        last = attempt;
                        prototype.request_unlock();
                    }
                    Input::Window(Request::Lock(_)) => prototype.away(),
                    Input::Window(Request::Change(change)) => prototype.change(change),
                    Input::Window(Request::DeleteHistory) => prototype.delete_history(),
                    Input::Window(Request::ResetHistory) => prototype.reset_history(),
                    Input::Pressed(None) => break,
                    Input::Pressed(Some(index)) => match controls.get(index) {
                        Some(Control::Simulate(event)) => prototype.event(*event),
                        Some(Control::LateTouch) => {
                            let late = LedgerView::unlocked(&prototype.scenario().facts());
                            dropped = !window.show(late, last);
                        }
                        Some(Control::TerminalTouch) => panel.preview_history_touch(true),
                        Some(Control::Load(scenario)) => {
                            let reading = prototype.is_unlocked();
                            prototype = Prototype::new(*scenario);
                            if reading {
                                prototype.request_unlock();
                                prototype.event(Event::TouchAccepted);
                            }
                        }
                        None => {}
                    },
                }
            } else {
                prototype.tick();
            }
            // After a lock in the window this names the ended attempt, so it
            // cannot cancel an unlock the user has asked for since.
            revision = revision.wrapping_add(1);
            let shown = match prototype.view() {
                LedgerView::Handoff(count) => window.show_handoff(count, revision),
                view => window.show(view, attempt),
            };
            if !shown {
                // The user has already left that unlock.
                prototype.lock();
            }
            if !prototype.is_unlocked() && !prototype.unlock_is_waiting() {
                attempt = None;
            }
            let (text, enabled) = status(&prototype, last.is_some(), dropped);
            panel.update(text, enabled);
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod pictures {
    use std::path::Path;

    use anyhow::Result;
    use oshioki_agent::{
        ledger_view::{LedgerView, OutcomeFilter, Refusal, Section},
        ledger_window::{Picture, render as draw},
    };
    use oshioki_enclave::PrototypeControls;

    use super::ledger_scenarios::{Event, Prototype, Scenario};

    const PLAIN: Picture<'static> = Picture {
        width: 940.0,
        height: 600.0,
        dark: false,
        section: Section::Activity,
        preferences_preview: 0,
        selected: 0,
        search: "",
        outcome: None,
        confirming: false,
        reading: false,
        reduce_motion: false,
    };

    fn open(scenario: Scenario) -> LedgerView {
        LedgerView::unlocked(&scenario.facts())
    }

    pub fn render(directory: &Path) -> Result<()> {
        std::fs::create_dir_all(directory)?;
        for (style, dark) in [("light", false), ("dark", true)] {
            for (name, view, picture) in pictures() {
                let path = directory.join(format!("{name}-{style}.png"));
                draw(view, &Picture { dark, ..picture }, &path)?;
            }
            oshioki_enclave::render_ledger_menu_bar(
                &directory.join(format!("menu-bar-{style}.png")),
                dark,
            )?;
            let mut prototype = Prototype::new(Scenario::Everyday);
            prototype.request_unlock();
            prototype.event(Event::RequestArrives { soon: false });
            let (status, enabled) = super::interactive::status(&prototype, true, false);
            PrototypeControls::render(
                super::interactive::TITLE,
                super::interactive::SUBTITLE,
                &super::interactive::groups(),
                &status,
                &enabled,
                &directory.join(format!("prototype-controls-{style}.png")),
                dark,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // One entry per screenshot.
    fn pictures() -> Vec<(&'static str, LedgerView, Picture<'static>)> {
        let narrow = Picture {
            width: 560.0,
            height: 560.0,
            ..PLAIN
        };
        let small = Picture {
            width: 460.0,
            height: 420.0,
            ..PLAIN
        };
        let connections = Picture {
            section: Section::Connections,
            ..PLAIN
        };
        let settings = Picture {
            section: Section::Settings,
            ..PLAIN
        };
        let confirming = Picture {
            confirming: true,
            ..PLAIN
        };
        vec![
            ("01-locked", LedgerView::Locked, PLAIN),
            ("02-unlocking", LedgerView::Unlocking, PLAIN),
            (
                "02-unlocking-reduce-motion",
                LedgerView::Unlocking,
                Picture {
                    reduce_motion: true,
                    ..PLAIN
                },
            ),
            ("03-approval-waiting", LedgerView::ApprovalWaiting, PLAIN),
            ("03-review-first", LedgerView::Handoff(1), PLAIN),
            (
                "04-refused-cancelled",
                LedgerView::Refused(Refusal::Cancelled),
                PLAIN,
            ),
            (
                "04-refused-other-viewer",
                LedgerView::Refused(Refusal::OtherViewer),
                PLAIN,
            ),
            ("05-activity", open(Scenario::Everyday), PLAIN),
            (
                "05-activity-sudoedit",
                open(Scenario::Everyday),
                Picture {
                    selected: 2,
                    ..PLAIN
                },
            ),
            (
                "05-activity-signed-denial",
                open(Scenario::Everyday),
                Picture {
                    selected: 3,
                    ..PLAIN
                },
            ),
            (
                "05-activity-auto-denied",
                open(Scenario::Everyday),
                Picture {
                    selected: 4,
                    ..PLAIN
                },
            ),
            (
                "05-activity-sudo-login",
                open(Scenario::Everyday),
                Picture {
                    selected: 7,
                    ..PLAIN
                },
            ),
            (
                "05-activity-search",
                open(Scenario::Everyday),
                Picture {
                    search: "nerv",
                    outcome: Some(OutcomeFilter::Signed),
                    ..PLAIN
                },
            ),
            (
                "05-activity-no-matches",
                open(Scenario::Everyday),
                Picture {
                    search: "nothing like this",
                    ..PLAIN
                },
            ),
            ("06-long-and-hostile", open(Scenario::Difficult), PLAIN),
            (
                "06-long-command",
                open(Scenario::Difficult),
                Picture {
                    selected: 1,
                    ..PLAIN
                },
            ),
            (
                "06-sudoedit-multi",
                open(Scenario::Difficult),
                Picture {
                    selected: 2,
                    ..PLAIN
                },
            ),
            ("07-narrow-list", open(Scenario::Everyday), narrow),
            (
                "07-narrow-receipt",
                open(Scenario::Everyday),
                Picture {
                    reading: true,
                    ..narrow
                },
            ),
            (
                "07-smallest-hostile",
                open(Scenario::Difficult),
                Picture {
                    reading: true,
                    ..small
                },
            ),
            (
                "07-smallest-settings",
                open(Scenario::NotRecorded),
                Picture {
                    section: Section::Settings,
                    ..small
                },
            ),
            ("08-no-history", open(Scenario::NoHistory), PLAIN),
            ("08-recording-off", open(Scenario::RecordingOff), PLAIN),
            (
                "08-recording-stopped",
                open(Scenario::RecordingStopped),
                PLAIN,
            ),
            ("08-not-recorded", open(Scenario::NotRecorded), PLAIN),
            ("09-unreadable", LedgerView::Unreadable, PLAIN),
            ("09-unreadable-reset", LedgerView::Unreadable, confirming),
            (
                "10-connections",
                open(Scenario::Everyday),
                Picture {
                    height: 1080.0,
                    ..connections
                },
            ),
            (
                "10-connections-none",
                open(Scenario::NoHistory),
                connections,
            ),
            (
                "10-connections-hostile",
                open(Scenario::Difficult),
                connections,
            ),
            ("11-settings", open(Scenario::Everyday), settings),
            (
                "11-settings-delete",
                open(Scenario::Everyday),
                Picture {
                    confirming: true,
                    ..settings
                },
            ),
            (
                "12-safety-filter-jev",
                open(Scenario::Everyday),
                Picture {
                    height: 980.0,
                    preferences_preview: 1,
                    ..settings
                },
            ),
            (
                "12-safety-filter-jev-advanced",
                open(Scenario::Everyday),
                Picture {
                    height: 920.0,
                    preferences_preview: 2,
                    ..settings
                },
            ),
            (
                "12-safety-filter-claude",
                open(Scenario::Everyday),
                Picture {
                    height: 760.0,
                    preferences_preview: 3,
                    ..settings
                },
            ),
            (
                "12-safety-filter-error",
                open(Scenario::Everyday),
                Picture {
                    height: 760.0,
                    preferences_preview: 4,
                    ..settings
                },
            ),
            (
                "12-safety-filter-narrow",
                open(Scenario::Everyday),
                Picture {
                    width: 460.0,
                    height: 620.0,
                    preferences_preview: 1,
                    ..settings
                },
            ),
        ]
    }
}
