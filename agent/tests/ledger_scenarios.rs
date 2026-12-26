//! The simulated agent behind both Ledger prototypes. Its order of events is
//! the one the real prompt gate must follow.

#[path = "../examples/ledger_scenarios/mod.rs"]
mod ledger_scenarios;

use ledger_scenarios::{Event, Prototype, Scenario};
use oshioki_agent::ledger_view::{Change, Contents, Decision, LedgerView, Outcome, Query, Refusal};

fn unlocked(scenario: Scenario) -> Prototype {
    let mut prototype = Prototype::new(scenario);
    prototype.request_unlock();
    prototype.event(Event::TouchAccepted);
    prototype
}

fn contents(prototype: &Prototype) -> Box<Contents> {
    let LedgerView::Unlocked(contents) = prototype.view() else {
        panic!("the prototype is not unlocked");
    };
    contents
}

#[test]
fn every_scenario_has_a_name_and_opens() {
    for scenario in Scenario::ALL {
        assert_eq!(Scenario::from_name(scenario.name()), Some(scenario));
        assert!(!scenario.title().is_empty());
        let view = unlocked(scenario).view();
        assert_eq!(
            matches!(view, LedgerView::Unreadable),
            scenario == Scenario::Unreadable
        );
    }
}

#[test]
fn a_request_during_an_unlock_waits_for_a_deliberate_review() {
    let mut prototype = Prototype::new(Scenario::Everyday);
    prototype.request_unlock();
    prototype.event(Event::RequestArrives { soon: false });
    assert!(matches!(prototype.view(), LedgerView::Handoff(1)));
    // The finger that was reaching for the unlock lands now.
    prototype.event(Event::TouchAccepted);
    prototype.request_unlock();
    assert!(matches!(prototype.view(), LedgerView::Handoff(1)));

    prototype.event(Event::RequestArrives { soon: false });
    assert!(matches!(prototype.view(), LedgerView::Handoff(2)));
    prototype.event(Event::ReviewRequest);
    assert!(matches!(prototype.view(), LedgerView::ApprovalWaiting));
    prototype.event(Event::RequestEnds(Outcome::Signed(Decision::Approve)));
    assert!(matches!(prototype.view(), LedgerView::ApprovalWaiting));
    prototype.event(Event::RequestEnds(Outcome::Dismissed));
    assert!(matches!(prototype.view(), LedgerView::Locked));
}

#[test]
fn a_request_while_reading_locks_and_needs_a_new_unlock() {
    let mut prototype = unlocked(Scenario::Everyday);
    let before = contents(&prototype).activity.receipts.len();
    prototype.event(Event::RequestArrives { soon: false });
    prototype.lock();
    assert!(matches!(prototype.view(), LedgerView::ApprovalWaiting));
    prototype.event(Event::RequestEnds(Outcome::Dismissed));
    prototype.event(Event::TouchAccepted);
    assert!(matches!(prototype.view(), LedgerView::Locked));

    prototype.request_unlock();
    prototype.event(Event::TouchAccepted);
    let after = contents(&prototype);
    assert_eq!(after.activity.receipts.len(), before + 1);
    assert_eq!(after.activity.receipts[0].row_title, "Dismissed here");
}

#[test]
fn a_skipped_review_is_recorded_as_no_decision() {
    let mut prototype = unlocked(Scenario::NoHistory);
    prototype.event(Event::RequestArrives { soon: true });
    prototype.event(Event::SkipRequest);
    prototype.request_unlock();
    prototype.event(Event::TouchAccepted);
    let contents = contents(&prototype);
    assert_eq!(contents.activity.receipts[0].row_title, "No decision");
}

#[test]
fn settings_and_deletion_stay_in_memory_and_need_an_unlock() {
    let mut prototype = Prototype::new(Scenario::Everyday);
    prototype.change(Change::AllowTmux(true));
    prototype.delete_history();
    prototype.request_unlock();
    prototype.event(Event::TouchRefused(Refusal::Cancelled));
    assert!(matches!(
        prototype.view(),
        LedgerView::Refused(Refusal::Cancelled)
    ));
    prototype.request_unlock();
    prototype.event(Event::TouchAccepted);
    assert!(!contents(&prototype).settings.allow_tmux);

    prototype.change(Change::RetentionDays(1));
    let kept = contents(&prototype);
    assert_eq!(kept.settings.retention_days, 1);
    assert_eq!(kept.activity.days(&Query::default()).len(), 1);
    prototype.delete_history();
    assert!(contents(&prototype).activity.empty.is_some());
    prototype.change(Change::Recording(false));
    assert!(matches!(prototype.view(), LedgerView::Locked));
}

#[test]
fn resetting_unreadable_history_starts_again_locked() {
    let mut prototype = unlocked(Scenario::Unreadable);
    prototype.reset_history();
    assert!(matches!(prototype.view(), LedgerView::Locked));
    prototype.request_unlock();
    prototype.event(Event::TouchAccepted);
    assert!(contents(&prototype).activity.empty.is_some());
}
