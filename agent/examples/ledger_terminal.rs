//! Interactive prototype of the terminal Ledger, on invented data.
//!
//! The Ledger itself is the library code the agent will use. This program adds
//! a strip of controls below it that simulate Touch ID and arriving requests.
//! It uses no Touch ID, key, agent, socket, network or stored history, and
//! forgets every change when it exits. See docs/design-prototypes.md.

mod ledger_scenarios;

use std::fmt::Write as _;

use anyhow::{Result, bail};
use ledger_scenarios::{Event, Prototype, Scenario};
use oshioki_agent::{
    ledger_terminal::{Attempt, Host, LockReason, Request, SMALLEST, TerminalEvent, run},
    ledger_view::{Decision, LedgerView, Outcome, Refusal},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyModifiers},
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
};

/// Width of the narrow preview.
const NARROW: u16 = 60;

/// What one control does, and when it can do anything.
struct Control {
    key: char,
    label: &'static str,
    act: fn(&mut Simulator),
    applies: fn(&Prototype) -> bool,
}

const ALWAYS: fn(&Prototype) -> bool = |_| true;

/// Most relevant first. The Mac prototype uses the same keys where both have the
/// same control.
const CONTROLS: &[Control] = &[
    Control {
        key: 't',
        label: "touch accepted",
        act: |to| to.agent.event(Event::TouchAccepted),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'c',
        label: "cancelled",
        act: |to| to.refuse(Refusal::Cancelled),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'w',
        label: "wrong finger",
        act: |to| to.refuse(Refusal::Failed),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'a',
        label: "approve",
        act: |to| to.end(Outcome::Signed(Decision::Approve)),
        applies: Prototype::approval_is_live,
    },
    Control {
        key: 'd',
        label: "sign a denial",
        act: |to| to.end(Outcome::Signed(Decision::Deny)),
        applies: Prototype::approval_is_live,
    },
    Control {
        key: 'x',
        label: "dismiss",
        act: |to| to.end(Outcome::Dismissed),
        applies: Prototype::approval_is_live,
    },
    Control {
        key: 'e',
        label: "let it expire",
        act: |to| to.end(Outcome::Expired),
        applies: Prototype::approval_is_live,
    },
    Control {
        key: 'r',
        label: "request arrives",
        act: |to| to.agent.event(Event::RequestArrives { soon: false }),
        applies: |agent| !agent.approval_is_live(),
    },
    Control {
        key: 'j',
        label: "request just after an unlock",
        act: |to| to.agent.event(Event::RequestArrives { soon: true }),
        applies: no_request,
    },
    Control {
        key: 'l',
        label: "sleep or screen lock",
        act: |to| to.agent.event(Event::Relock),
        applies: Prototype::is_unlocked,
    },
    Control {
        key: 'g',
        label: "late touch arrives",
        act: |to| to.late_touch = true,
        applies: no_unlock,
    },
    Control {
        key: 'o',
        label: "time out",
        act: |to| to.refuse(Refusal::TimedOut),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'n',
        label: "no sensor",
        act: |to| to.refuse(Refusal::TouchIdUnavailable),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'm',
        label: "open in another viewer",
        act: |to| to.refuse(Refusal::OtherViewer),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'p',
        label: "another prompt open",
        act: |to| to.refuse(Refusal::OtherPrompt),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'f',
        label: "storage fault",
        act: |to| to.refuse(Refusal::Unavailable),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'h',
        label: "SSH or shared terminal",
        act: |to| to.refuse(Refusal::NotLocalTerminal),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'u',
        label: "tmux",
        act: |to| to.refuse(Refusal::TmuxNotAllowed),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 'b',
        label: "no focus reports",
        act: |to| to.refuse(Refusal::NoFocusReports),
        applies: Prototype::unlock_is_waiting,
    },
    Control {
        key: 's',
        label: "narrow on or off",
        act: |to| to.narrow = !to.narrow,
        applies: ALWAYS,
    },
    Control {
        key: '!',
        label: "crash",
        act: |_| panic!("simulated crash: the terminal should be back to normal"),
        applies: ALWAYS,
    },
];

fn no_request(agent: &Prototype) -> bool {
    !agent.approval_is_live() && !agent.review_is_waiting()
}

fn no_unlock(agent: &Prototype) -> bool {
    !agent.is_unlocked() && !agent.unlock_is_waiting()
}

// Unrelated switches, not one state.
#[allow(clippy::struct_excessive_bools)]
struct Simulator {
    agent: Prototype,
    changed: bool,
    /// The unlock being answered, and the last one, for the late touch.
    attempt: Option<Attempt>,
    last: Option<Attempt>,
    /// Ctrl-P was pressed and the next key is a control.
    armed: bool,
    narrow: bool,
    /// Send the success of an unlock that has already ended.
    late_touch: bool,
    /// Whether this terminal has ever reported a focus change.
    focus_reports: bool,
}

impl Simulator {
    fn new(scenario: Scenario) -> Self {
        Self {
            agent: Prototype::new(scenario),
            changed: true,
            attempt: None,
            last: None,
            armed: false,
            narrow: false,
            late_touch: false,
            focus_reports: false,
        }
    }

    /// An open Oshioki stays open, to compare scenarios without unlocking each.
    fn start(&mut self, scenario: Scenario) {
        let reading = self.agent.is_unlocked();
        self.agent = Prototype::new(scenario);
        if reading {
            self.agent.request_unlock();
            self.agent.event(Event::TouchAccepted);
        }
    }

    fn refuse(&mut self, refusal: Refusal) {
        self.agent.event(Event::TouchRefused(refusal));
    }

    fn end(&mut self, outcome: Outcome) {
        self.agent.event(Event::RequestEnds(outcome));
    }

    fn control(&mut self, key: char) {
        let digit = key.to_digit(10).and_then(|digit| digit.checked_sub(1));
        let scenario = digit.and_then(|digit| Scenario::ALL.get(digit as usize));
        if let Some(scenario) = scenario.filter(|_| no_request(&self.agent)) {
            self.start(*scenario);
        }
        let control = CONTROLS.iter().find(|control| control.key == key);
        if let Some(control) = control.filter(|control| (control.applies)(&self.agent)) {
            (control.act)(self);
        }
        self.changed = true;
    }

    fn situation(&self) -> &'static str {
        if self.agent.unlock_is_waiting() {
            "Touch ID prompt is up"
        } else if self.agent.approval_is_live() {
            "approval window is up"
        } else if self.agent.review_is_waiting() {
            "request is held for review"
        } else if self.agent.is_unlocked() {
            "unlocked"
        } else {
            "locked"
        }
    }

    /// The controls that can do something now, most relevant first, wrapped to
    /// `columns`. Until Ctrl-P is pressed only the first line is shown, to
    /// leave the Ledger its room.
    fn control_lines(&self, columns: usize) -> Vec<Line<'static>> {
        let mut lines = vec![Line::raw(if self.armed { "Press" } else { "Ctrl-P, then" })];
        let controls = CONTROLS
            .iter()
            .filter(|control| (control.applies)(&self.agent))
            .map(|control| (control.key.to_string(), control.label));
        let samples = (format!("1-{}", Scenario::ALL.len()), "other sample history");
        for (key, label) in controls.chain(no_request(&self.agent).then_some(samples)) {
            let needed = 3 + key.len() + label.len();
            if lines
                .last()
                .is_none_or(|line| line.width() + needed > columns)
            {
                if !self.armed {
                    break;
                }
                lines.push(Line::default());
            }
            if let Some(line) = lines.last_mut() {
                line.push_span(Span::raw("  "));
                line.push_span(Span::styled(key, Style::new().add_modifier(Modifier::BOLD)));
                line.push_span(Span::raw(format!(" {label}")));
            }
        }
        lines
    }
}

impl Host for Simulator {
    fn ask(&mut self, request: Request) -> Result<()> {
        match request {
            Request::Unlock(attempt) => {
                self.attempt = Some(attempt);
                self.last = self.attempt;
                self.agent.request_unlock();
            }
            Request::CancelUnlock => self.agent.event(Event::TouchRefused(Refusal::Cancelled)),
            Request::Review => self.agent.event(Event::ReviewRequest),
            Request::Skip => self.agent.event(Event::SkipRequest),
            Request::ResetHistory => self.agent.reset_history(),
            Request::DeleteHistory => self.agent.delete_history(),
            Request::Change(change) => self.agent.change(change),
            Request::Lock(reason) => {
                // A viewer that stops or leaves can no longer review anything.
                if matches!(
                    reason,
                    LockReason::Suspended | LockReason::Closed | LockReason::FocusLost
                ) {
                    self.agent.away();
                } else {
                    self.agent.lock();
                }
            }
        }
        self.changed = true;
        Ok(())
    }

    fn news(&mut self) -> Result<Option<(LedgerView, Option<Attempt>)>> {
        self.changed |= self.agent.tick();
        if std::mem::take(&mut self.late_touch) {
            // The Ledger must ignore this. The true view follows it.
            let late = LedgerView::unlocked(&self.agent.scenario().facts());
            return Ok(Some((late, self.last)));
        }
        if !std::mem::take(&mut self.changed) {
            return Ok(None);
        }
        let answer = (self.agent.view(), self.attempt);
        // Once an unlock has ended, what follows is no answer to it.
        if !self.agent.is_unlocked() && !self.agent.unlock_is_waiting() {
            self.attempt = None;
        }
        Ok(Some(answer))
    }

    fn intercept(&mut self, event: &TerminalEvent) -> bool {
        match event {
            TerminalEvent::FocusLost | TerminalEvent::FocusGained => {
                self.focus_reports = true;
                false
            }
            TerminalEvent::Key(key) if self.armed => {
                self.armed = false;
                if let KeyCode::Char(key) = key.code {
                    self.control(key);
                }
                true
            }
            TerminalEvent::Key(key)
                if key.code == KeyCode::Char('p')
                    && key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                self.armed = true;
                true
            }
            _ => false,
        }
    }

    fn surround(&mut self, frame: &mut Frame) -> Rect {
        let area = frame.area();
        let theme = Style::new().add_modifier(Modifier::REVERSED);
        let lines = self.control_lines(usize::from(area.width));
        // Give the Ledger the room first. On a short terminal the strip shrinks
        // to its heading.
        let spare = area.height.saturating_sub(SMALLEST.1.max(area.height / 2));
        let height = u16::try_from(lines.len() + 1).unwrap_or(spare).min(spare);
        let mut ledger = Rect {
            height: area.height - height,
            ..area
        };
        if height > 0 {
            let heading = format!(
                " PROTOTYPE, not part of Oshioki · {} · {}{}",
                self.situation(),
                self.agent.scenario().title(),
                if self.focus_reports {
                    " · focus reports work"
                } else {
                    ""
                },
            );
            let heading = format!("{heading:<width$}", width = usize::from(area.width));
            let buffer = frame.buffer_mut();
            buffer.set_line(
                area.x,
                ledger.bottom(),
                &Line::styled(heading, theme),
                area.width,
            );
            for (row, line) in (ledger.bottom() + 1..area.bottom()).zip(&lines) {
                buffer.set_line(area.x, row, line, area.width);
            }
        }
        if self.narrow && ledger.width > NARROW {
            ledger.width = NARROW;
            let buffer = frame.buffer_mut();
            for row in ledger.top()..ledger.bottom() {
                buffer.set_string(ledger.right(), row, "▏", Style::new());
            }
        }
        ledger
    }
}

fn usage() -> String {
    let mut text = String::from(
        "usage: scripts/prototype ledger-terminal [SCENARIO]\n\n\
         Opens the terminal Ledger on invented data. Nothing is saved.\n\
         Press Ctrl-P, then a key, to simulate Touch ID or a request.\n\n\
         Scenarios:\n",
    );
    for (number, scenario) in (1..).zip(Scenario::ALL) {
        let _ = writeln!(
            text,
            "  {number}  {:<18} {}",
            scenario.name(),
            scenario.title()
        );
    }
    text
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let scenario = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => Scenario::Everyday,
        ["-h" | "--help"] => {
            print!("{}", usage());
            return Ok(());
        }
        [name] => match Scenario::from_name(name) {
            Some(scenario) => scenario,
            None => bail!("no scenario named {name:?}\n\n{}", usage()),
        },
        _ => bail!("choose one scenario\n\n{}", usage()),
    };
    run(&mut Simulator::new(scenario))
}
