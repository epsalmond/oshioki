//! Drives the terminal Ledger with the sample scenarios and reads what it
//! draws, at sizes from one cell up.

#[path = "../examples/ledger_scenarios/mod.rs"]
mod ledger_scenarios;

use std::time::Instant;

use ledger_scenarios::{Event, Prototype, Scenario};
use oshioki_agent::{
    ledger_terminal::{
        Attempt, FOCUS_GRACE, IDLE_LIMIT, LedgerScreen, LockReason, Pressed, Request, SMALLEST,
        Shown, Theme, WIDE,
    },
    ledger_view::{Change, LedgerView, Refusal},
};
use ratatui::{
    Terminal,
    backend::TestBackend,
    buffer::{Buffer, Cell},
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::Rect,
    style::Color,
};

const STANDARD: (u16, u16) = (100, 40);
const NARROW: (u16, u16) = (50, 40);

fn unlocked(scenario: Scenario) -> LedgerScreen {
    let mut screen = LedgerScreen::new(Instant::now());
    unlock(&mut screen, scenario, Instant::now());
    screen
}

/// Presses Unlock and answers it, as an agent would.
fn unlock(screen: &mut LedgerScreen, scenario: Scenario, now: Instant) {
    let attempt = begin_unlock(screen, now);
    screen.show(LedgerView::Unlocking, Some(attempt), now);
    contents(screen, scenario, attempt, now);
    assert!(screen.is_unlocked());
}

fn begin_unlock(screen: &mut LedgerScreen, now: Instant) -> Attempt {
    let key = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
    match screen.press(key, now) {
        Pressed::Ask(Request::Unlock(attempt)) => attempt,
        _ => panic!("Return did not ask to unlock"),
    }
}

fn contents(screen: &mut LedgerScreen, scenario: Scenario, attempt: Attempt, now: Instant) {
    screen.show(LedgerView::unlocked(&scenario.facts()), Some(attempt), now);
}

/// Shows a view that answers no unlock.
fn cover(screen: &mut LedgerScreen, view: LedgerView) -> Shown {
    screen.show(view, None, Instant::now())
}

fn press(screen: &mut LedgerScreen, code: KeyCode) -> Pressed {
    screen.press(KeyEvent::new(code, KeyModifiers::NONE), Instant::now())
}

fn control(screen: &mut LedgerScreen, letter: char) -> Pressed {
    let key = KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL);
    screen.press(key, Instant::now())
}

fn type_text(screen: &mut LedgerScreen, text: &str) {
    for letter in text.chars() {
        press(screen, KeyCode::Char(letter));
    }
}

fn draw(screen: &mut LedgerScreen, (width, height): (u16, u16), theme: Theme) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| screen.draw(frame, frame.area(), theme))
        .unwrap();
    terminal.backend().buffer().clone()
}

fn rows(buffer: &Buffer) -> Vec<String> {
    buffer
        .content
        .chunks(usize::from(buffer.area.width.max(1)))
        .map(|row| row.iter().map(Cell::symbol).collect())
        .collect()
}

fn text(screen: &mut LedgerScreen, size: (u16, u16)) -> String {
    rows(&draw(screen, size, Theme::new(true))).join("\n")
}

fn asks(pressed: Pressed, request: Request) -> bool {
    pressed == Pressed::Ask(request)
}

#[test]
fn every_state_draws_at_every_size_without_raw_characters() {
    let sizes = [
        (1, 1),
        (5, 2),
        (23, 7),
        (24, 8),
        (40, 10),
        (79, 24),
        (80, 24),
        (200, 60),
    ];
    let mut screens = Vec::new();
    for scenario in Scenario::ALL {
        for keys in ["1", "2", "3", "1\n", "2\n", "3\n"] {
            let mut screen = unlocked(scenario);
            for key in keys.chars() {
                press(
                    &mut screen,
                    if key == '\n' {
                        KeyCode::Enter
                    } else {
                        KeyCode::Char(key)
                    },
                );
            }
            screens.push(screen);
        }
    }
    let covers = Refusal::ALL.into_iter().map(LedgerView::Refused).chain([
        LedgerView::Locked,
        LedgerView::Unlocking,
        LedgerView::ApprovalWaiting,
        LedgerView::Handoff(1),
        LedgerView::Unreadable,
    ]);
    for view in covers {
        let mut screen = LedgerScreen::new(Instant::now());
        let attempt = begin_unlock(&mut screen, Instant::now());
        let shown = screen.show(view, Some(attempt), Instant::now());
        assert_eq!(shown, Shown::Applied);
        screens.push(screen);
    }
    for screen in &mut screens {
        for size in sizes {
            for line in rows(&draw(screen, size, Theme::new(true))) {
                let raw = |c: char| c.is_control() || "\u{202e}\u{200b}\u{feff}".contains(c);
                assert!(!line.contains(raw), "{}", line.escape_debug());
            }
            // Scroll everything to its end and back while at this size.
            press(screen, KeyCode::End);
            draw(screen, size, Theme::new(true));
            press(screen, KeyCode::Home);
        }
    }
}

#[test]
fn drawing_stays_inside_its_rectangle() {
    let mut screen = unlocked(Scenario::Difficult);
    for (width, height) in [(3, 2), SMALLEST, (40, 9), (61, 17), (WIDE, 17)] {
        let area = Rect::new(47, 3, width, height);
        let mut terminal = Terminal::new(TestBackend::new(150, 30)).unwrap();
        terminal
            .draw(|frame| screen.draw(frame, area, Theme::new(true)))
            .unwrap();
        let buffer = terminal.backend().buffer();
        for (index, cell) in buffer.content.iter().enumerate() {
            let position = buffer.pos_of(index);
            if !area.contains(position.into()) {
                assert_eq!(cell, &Cell::EMPTY, "drew at {position:?}");
            }
        }
    }
}

#[test]
fn lock_is_visible_in_every_section_at_every_size() {
    for scenario in [Scenario::Everyday, Scenario::Difficult] {
        for section in ['1', '2', '3'] {
            let mut screen = unlocked(scenario);
            press(&mut screen, KeyCode::Char(section));
            for width in 12..=120 {
                for height in [1, 8, 24] {
                    let shown = rows(&draw(&mut screen, (width, height), Theme::new(true)));
                    assert!(
                        shown[0].contains("Lock  Ctrl-L"),
                        "{width}x{height}: {}",
                        shown[0]
                    );
                }
            }
        }
    }
}

#[test]
fn locking_clears_content_search_selection_and_section() {
    let mut screen = unlocked(Scenario::Everyday);
    press(&mut screen, KeyCode::Char('/'));
    type_text(&mut screen, "docker");
    press(&mut screen, KeyCode::Enter);
    press(&mut screen, KeyCode::Char('o'));
    press(&mut screen, KeyCode::Char('3'));
    assert!(asks(
        control(&mut screen, 'l'),
        Request::Lock(LockReason::Key)
    ));
    let locked = text(&mut screen, STANDARD);
    assert!(locked.contains("Oshioki is locked"));
    for private in ["docker", "nerv-magi-01", "codex", "Activity", "sample-mac"] {
        assert!(!locked.contains(private), "{private} survived the lock");
    }

    unlock(&mut screen, Scenario::Everyday, Instant::now());
    let again = text(&mut screen, STANDARD);
    assert!(again.contains("Search activity"));
    assert!(again.contains("All outcomes"));
    assert!(again.contains("› 09:41"));
}

#[test]
fn a_late_answer_reveals_nothing_and_ends_nothing() {
    let now = Instant::now();
    let sample = || LedgerView::unlocked(&Scenario::Everyday.facts());
    // Contents and the wait for them need an attempt.
    let mut screen = LedgerScreen::new(now);
    assert_eq!(cover(&mut screen, sample()), Shown::Dropped);
    let wait = screen.show(LedgerView::Unlocking, None, now);
    assert_eq!(wait, Shown::Dropped);

    // Each way an unlock can end.
    let ends: [fn(&mut LedgerScreen); 7] = [
        |screen| assert!(asks(press(screen, KeyCode::Esc), Request::CancelUnlock)),
        |screen| {
            screen.lock(LockReason::Suspended, Instant::now());
        },
        |screen| {
            cover(screen, LedgerView::Locked);
        },
        |screen| {
            let refused = LedgerView::Refused(Refusal::Failed);
            screen.show(refused, Some(Attempt(1)), Instant::now());
        },
        |screen| {
            cover(screen, LedgerView::Handoff(1));
        },
        |screen| {
            cover(screen, LedgerView::ApprovalWaiting);
        },
        |screen| {
            contents(screen, Scenario::Everyday, Attempt(1), Instant::now());
            screen.lock(LockReason::Key, Instant::now());
        },
    ];
    for end in ends {
        let mut screen = LedgerScreen::new(now);
        let first = begin_unlock(&mut screen, now);
        let wait = screen.show(LedgerView::Unlocking, Some(first), now);
        assert_eq!(wait, Shown::Applied);
        end(&mut screen);
        let before = text(&mut screen, STANDARD);
        assert!(!before.contains("Waiting for Touch ID"));
        for late in [LedgerView::Unlocking, sample(), LedgerView::Locked] {
            assert_eq!(screen.show(late, Some(first), now), Shown::Dropped);
        }
        assert_eq!(text(&mut screen, STANDARD), before);

        // The user tries again. The first attempt can neither ride on the
        // second nor end it.
        cover(&mut screen, LedgerView::Locked);
        let second = begin_unlock(&mut screen, now);
        screen.show(LedgerView::Unlocking, Some(second), now);
        for late in [
            sample(),
            LedgerView::Locked,
            LedgerView::Refused(Refusal::Cancelled),
        ] {
            assert_eq!(screen.show(late, Some(first), now), Shown::Dropped);
        }
        assert!(text(&mut screen, STANDARD).contains("Waiting for Touch ID"));
        assert_eq!(screen.show(sample(), Some(second), now), Shown::Applied);
        assert!(text(&mut screen, STANDARD).contains("systemctl"));
    }
}

#[test]
fn a_lock_that_answers_nothing_and_a_waiting_request_always_apply() {
    let now = Instant::now();
    for reading in [false, true] {
        for (view, attempt) in [
            (LedgerView::Locked, None),
            (LedgerView::ApprovalWaiting, None),
            (LedgerView::Handoff(1), Some(Attempt(99))),
        ] {
            let mut screen = LedgerScreen::new(now);
            let first = begin_unlock(&mut screen, now);
            screen.show(LedgerView::Unlocking, Some(first), now);
            if reading {
                contents(&mut screen, Scenario::Everyday, first, now);
            }
            assert_ne!(screen.show(view, attempt, now), Shown::Dropped);
            contents(&mut screen, Scenario::Everyday, first, now);
            assert!(!screen.is_unlocked());
            assert!(!text(&mut screen, STANDARD).contains("systemctl"));
        }
    }
}

#[test]
fn every_notice_is_shown_in_activity_and_settings() {
    let mut facts = Scenario::NotRecorded.facts();
    facts.deletion_paused = true;
    for size in [STANDARD, NARROW] {
        let mut screen = LedgerScreen::new(Instant::now());
        let attempt = begin_unlock(&mut screen, Instant::now());
        let view = LedgerView::unlocked(&facts);
        screen.show(view, Some(attempt), Instant::now());
        for section in ['1', '3'] {
            press(&mut screen, KeyCode::Char(section));
            let shown = text(&mut screen, size);
            for word in ["weren’t saved", "receipt can’t be read", "being deleted."] {
                assert!(shown.contains(word), "{word} missing in\n{shown}");
            }
        }
    }
}

#[test]
fn content_waits_for_a_terminal_that_lost_the_focus() {
    let now = Instant::now();
    let unfocused = || {
        let mut screen = LedgerScreen::new(now);
        let attempt = begin_unlock(&mut screen, now);
        screen.show(LedgerView::Unlocking, Some(attempt), now);
        // The Touch ID sheet takes the focus.
        assert!(screen.focus(false, now).is_none());
        contents(&mut screen, Scenario::Everyday, attempt, now);
        assert!(!text(&mut screen, STANDARD).contains("systemctl"));
        screen
    };
    // It comes back when the sheet closes.
    let mut screen = unfocused();
    assert!(screen.overdue(now).is_none());
    screen.focus(true, now);
    assert!(text(&mut screen, STANDARD).contains("systemctl"));
    assert!(screen.overdue(now + FOCUS_GRACE).is_none());
    // Losing it again locks at once.
    let request = screen.focus(false, now);
    assert!(request == Some(Request::Lock(LockReason::FocusLost)));
    assert!(!screen.is_unlocked());

    // The user went to another app instead. A refresh buys no more time.
    let mut screen = unfocused();
    let refreshed = now + FOCUS_GRACE / 2;
    contents(&mut screen, Scenario::Everyday, Attempt(1), refreshed);
    assert_eq!(
        screen.overdue(now + FOCUS_GRACE),
        Some(LockReason::FocusLost)
    );

    // A key can only come from a focused terminal, but was pressed blind.
    let mut screen = unfocused();
    assert!(press(&mut screen, KeyCode::Char('q')) == Pressed::Nothing);
    assert!(text(&mut screen, STANDARD).contains("systemctl"));
}

#[test]
fn keys_do_nothing_that_there_is_no_room_to_show() {
    let mut screen = unlocked(Scenario::Everyday);
    press(&mut screen, KeyCode::Char('3'));
    press(&mut screen, KeyCode::End);
    text(&mut screen, (20, 5));
    for code in [KeyCode::Enter, KeyCode::Right, KeyCode::Enter, KeyCode::Up] {
        assert!(press(&mut screen, code) == Pressed::Nothing);
    }
    assert!(!text(&mut screen, STANDARD).contains("[ Cancel ]"));
    press(&mut screen, KeyCode::Enter);
    press(&mut screen, KeyCode::Right);
    text(&mut screen, (20, 5));
    assert!(press(&mut screen, KeyCode::Enter) == Pressed::Nothing);
    assert!(asks(
        control(&mut screen, 'l'),
        Request::Lock(LockReason::Key)
    ));
}

#[test]
fn a_narrow_terminal_still_shows_what_each_setting_means() {
    let mut screen = unlocked(Scenario::NotRecorded);
    press(&mut screen, KeyCode::Char('3'));
    press(&mut screen, KeyCode::Down);
    press(&mut screen, KeyCode::Down);
    let shown = text(&mut screen, NARROW);
    let words: Vec<_> = shown.split_whitespace().collect();
    assert!(
        words
            .join(" ")
            .contains("can contain passwords and tokens.")
    );
    assert!(shown.contains("weren’t saved"));
}

#[test]
fn losing_an_unlocked_view_asks_for_a_wipe() {
    for view in [
        LedgerView::Locked,
        LedgerView::ApprovalWaiting,
        LedgerView::Handoff(1),
    ] {
        let mut screen = unlocked(Scenario::Everyday);
        assert_eq!(cover(&mut screen, view), Shown::Cleared);
        assert!(!text(&mut screen, STANDARD).contains("codex"));
    }
}

#[test]
fn only_the_review_key_releases_a_held_request() {
    let mut agent = Prototype::new(Scenario::Everyday);
    agent.request_unlock();
    agent.event(Event::RequestArrives { soon: false });
    let mut screen = LedgerScreen::new(Instant::now());
    cover(&mut screen, agent.view());
    let shown = text(&mut screen, STANDARD);
    assert!(shown.contains("Ctrl-R   Review request"), "{shown}");
    assert!(shown.contains("Ctrl-S   Skip request"), "{shown}");
    // Whatever someone was typing when it arrived decides nothing.
    for letter in ' '..='~' {
        assert!(press(&mut screen, KeyCode::Char(letter)) == Pressed::Nothing);
    }
    for code in [KeyCode::Enter, KeyCode::Esc, KeyCode::Tab] {
        assert!(press(&mut screen, code) == Pressed::Nothing);
    }
    assert!(asks(control(&mut screen, 'r'), Request::Review));
    assert!(asks(control(&mut screen, 's'), Request::Skip));
    // The keys fit even where the explanation does not.
    for size in [SMALLEST, (23, 5)] {
        let small = text(&mut screen, size);
        assert!(
            small.contains("Ctrl-R") && small.contains("Ctrl-S"),
            "{small}"
        );
    }
}

#[test]
fn an_approval_in_progress_offers_no_unlock() {
    let mut screen = LedgerScreen::new(Instant::now());
    cover(&mut screen, LedgerView::ApprovalWaiting);
    assert!(text(&mut screen, STANDARD).contains("Approval waiting"));
    assert!(press(&mut screen, KeyCode::Enter) == Pressed::Nothing);
    assert!(control(&mut screen, 'r') == Pressed::Nothing);
}

#[test]
fn return_opens_details_only_when_there_is_no_room_beside_the_list() {
    let mut screen = unlocked(Scenario::Everyday);
    let wide = text(&mut screen, (WIDE, 40));
    assert!(wide.contains("Thu 24 Dec 2026") && wide.contains("Requested by"));

    let list = text(&mut screen, (WIDE - 1, 40));
    assert!(list.contains("Thu 24 Dec 2026") && !list.contains("Requested by"));
    press(&mut screen, KeyCode::Enter);
    let detail = text(&mut screen, NARROW);
    assert!(!detail.contains("Thu 24 Dec 2026") && detail.contains("Requested by"));
    press(&mut screen, KeyCode::Esc);
    assert!(text(&mut screen, NARROW).contains("Thu 24 Dec 2026"));
}

#[test]
fn details_show_every_receipt_field_in_the_shared_order() {
    let LedgerView::Unlocked(contents) = LedgerView::unlocked(&Scenario::Everyday.facts()) else {
        panic!("unlocked");
    };
    let mut screen = unlocked(Scenario::Everyday);
    for receipt in &contents.activity.receipts {
        let shown = text(&mut screen, (160, 60));
        let mut rest = shown.as_str();
        for part in [&receipt.title, &receipt.command]
            .into_iter()
            .map(String::as_str)
            .chain(receipt.fields.iter().map(|field| field.label))
        {
            let at = rest.find(part);
            rest = &rest[at.unwrap_or_else(|| panic!("{part} out of order in\n{shown}"))..];
        }
        press(&mut screen, KeyCode::Down);
    }
}

#[test]
fn search_and_filters_narrow_the_list_and_keep_letters_out_of_commands() {
    let mut screen = unlocked(Scenario::Everyday);
    press(&mut screen, KeyCode::Char('/'));
    // `q`, `o`, `s` and digits are text here.
    type_text(&mut screen, "sqo1");
    assert!(text(&mut screen, STANDARD).contains("No matching receipts"));
    control(&mut screen, 'u');
    screen.paste("build-vm\ndocker\x1b", Instant::now());
    press(&mut screen, KeyCode::Enter);
    let shown = text(&mut screen, STANDARD);
    assert!(shown.contains("build-vm · docker") && !shown.contains("nerv-magi-01 · systemctl"));

    press(&mut screen, KeyCode::Esc);
    press(&mut screen, KeyCode::Char('o'));
    press(&mut screen, KeyCode::Char('o'));
    let shown = text(&mut screen, STANDARD);
    assert!(shown.contains("nerv-magi-01 · reboot") && !shown.contains("nerv-magi-01 · systemctl"));
    press(&mut screen, KeyCode::Esc);
    assert!(text(&mut screen, STANDARD).contains("nerv-magi-01 · systemctl"));

    // A paste anywhere else presses nothing.
    screen.paste("3\n\n", Instant::now());
    assert!(text(&mut screen, STANDARD).contains("nerv-magi-01 · systemctl"));
}

#[test]
fn selection_survives_a_refresh_and_stays_in_view() {
    let mut screen = unlocked(Scenario::Busy);
    for _ in 0..150 {
        press(&mut screen, KeyCode::Down);
    }
    let before = text(&mut screen, STANDARD);
    let marked = |shown: &str| {
        shown
            .lines()
            .find(|line| line.contains('›'))
            .map(str::to_owned)
    };
    assert!(marked(&before).is_some());
    contents(&mut screen, Scenario::Busy, Attempt(1), Instant::now());
    assert_eq!(marked(&text(&mut screen, STANDARD)), marked(&before));
    press(&mut screen, KeyCode::End);
    assert!(marked(&text(&mut screen, (WIDE, 12))).is_some());
}

#[test]
fn deleting_needs_its_own_confirmation_and_defaults_to_cancel() {
    let mut screen = unlocked(Scenario::Everyday);
    press(&mut screen, KeyCode::Char('3'));
    press(&mut screen, KeyCode::End);
    assert!(press(&mut screen, KeyCode::Enter) == Pressed::Nothing);
    assert!(text(&mut screen, STANDARD).contains("[ Cancel ]"));
    assert!(press(&mut screen, KeyCode::Enter) == Pressed::Nothing);
    press(&mut screen, KeyCode::Enter);
    press(&mut screen, KeyCode::Right);
    assert!(text(&mut screen, SMALLEST).contains("[ Delete history ]"));
    assert!(asks(
        press(&mut screen, KeyCode::Enter),
        Request::DeleteHistory
    ));
}

#[test]
fn settings_ask_only_for_changes_that_delete() {
    let mut screen = unlocked(Scenario::Everyday);
    press(&mut screen, KeyCode::Char('3'));
    assert!(asks(
        press(&mut screen, KeyCode::Char(' ')),
        Request::Change(Change::Recording(false))
    ));
    press(&mut screen, KeyCode::Down);
    assert!(asks(
        press(&mut screen, KeyCode::Right),
        Request::Change(Change::RetentionDays(30))
    ));
    assert!(press(&mut screen, KeyCode::Left) == Pressed::Nothing);
    assert!(text(&mut screen, STANDARD).contains("Keep receipts for 1 day?"));
    press(&mut screen, KeyCode::Tab);
    assert!(asks(
        press(&mut screen, KeyCode::Enter),
        Request::Change(Change::RetentionDays(1))
    ));
}

#[test]
fn an_unreadable_history_resets_only_after_confirming() {
    let mut screen = LedgerScreen::new(Instant::now());
    cover(&mut screen, LedgerView::Unreadable);
    assert!(press(&mut screen, KeyCode::Enter) == Pressed::Nothing);
    press(&mut screen, KeyCode::Right);
    assert!(asks(
        press(&mut screen, KeyCode::Enter),
        Request::ResetHistory
    ));
}

#[test]
fn only_an_unlocked_ledger_goes_idle_and_keys_put_it_off() {
    let start = Instant::now();
    let mut screen = LedgerScreen::new(start);
    let late = start + IDLE_LIMIT;
    assert!(screen.overdue(late).is_none());
    unlock(&mut screen, Scenario::Everyday, start);
    assert!(screen.overdue(start + IDLE_LIMIT / 2).is_none());
    assert_eq!(screen.overdue(late), Some(LockReason::Idle));
    screen.press(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), late);
    assert!(screen.overdue(late).is_none());
}

#[test]
fn no_color_draws_no_colour() {
    let mut screen = unlocked(Scenario::NotRecorded);
    let colors = |buffer: Buffer| {
        let cells = buffer.content.into_iter();
        cells
            .filter(|cell| cell.fg != Color::Reset || cell.bg != Color::Reset)
            .count()
    };
    assert!(colors(draw(&mut screen, STANDARD, Theme::new(true))) > 0);
    assert_eq!(colors(draw(&mut screen, STANDARD, Theme::new(false))), 0);
}
