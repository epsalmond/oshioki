// Keep an AppKit exception in Ledger from escaping into approval or Swift.
#import <AppKit/AppKit.h>
#include "boundary.h"

// All entry points run on the main thread. A failed window can leave a
// partially cleared view behind, so it cannot be used again.
static bool broken;

static void Cleanup(void (^operation)(void)) {
    @try {
        operation();
    } @catch (NSException *exception) {
        (void)exception;
    }
}

void oshioki_ledger_destroy_window(void *window_pointer, void *item_pointer, void *observer_pointer) {
    NSWindow *window = (__bridge NSWindow *)window_pointer;
    NSStatusItem *item = (__bridge NSStatusItem *)item_pointer;
    id observer = (__bridge id)observer_pointer;
    // Each cleanup can fail independently. Continue removing the remaining UI.
    Cleanup(^{ window.delegate = nil; });
    Cleanup(^{ [window orderOut:nil]; });
    Cleanup(^{ window.contentView = nil; });
    Cleanup(^{ [window close]; });
    if (item) {
        Cleanup(^{ item.button.target = nil; });
        Cleanup(^{ [NSStatusBar.systemStatusBar removeStatusItem:item]; });
    }
    Cleanup(^{ [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:observer]; });
    Cleanup(^{ [NSNotificationCenter.defaultCenter removeObserver:observer]; });
    Cleanup(^{ [NSDistributedNotificationCenter.defaultCenter removeObserver:observer]; });
}

static bool Safely(void (^operation)(void)) {
    if (broken) return false;
    @try {
        operation();
        return !broken;
    } @catch (NSException *exception) {
        (void)exception;
        broken = true;
        oshioki_ledger_retire();
        return false;
    }
}

bool oshioki_ledger_install_safely(const OshiokiLedgerCopy *copy, OshiokiLedgerCallbacks callbacks, bool on_screen) {
    __block bool installed = false;
    return Safely(^{ installed = oshioki_ledger_install(copy, callbacks, on_screen); }) && installed;
}

bool oshioki_ledger_apply_safely(const OshiokiLedgerScreen *screen) {
    return Safely(^{ oshioki_ledger_apply(screen); });
}

bool oshioki_ledger_open_safely(void) {
    return Safely(^{ oshioki_ledger_open(); });
}

bool oshioki_ledger_open_ready_safely(void) {
    return Safely(^{ oshioki_ledger_open_ready(); });
}

bool oshioki_ledger_sheet_ended_safely(bool touched) {
    return Safely(^{ oshioki_ledger_sheet_ended(touched); });
}

bool oshioki_ledger_approval_waiting_safely(void) {
    return Safely(^{ oshioki_ledger_approval_waiting(); });
}

bool oshioki_ledger_approval_closed_safely(bool has_viewer) {
    return Safely(^{ oshioki_ledger_approval_closed(has_viewer); });
}

bool oshioki_ledger_restore_detached_safely(void) {
    return Safely(^{ oshioki_ledger_restore_detached(); });
}

bool oshioki_ledger_lock_safely(void *controller, int32_t reason) {
    return Safely(^{ oshioki_ledger_lock(controller, reason); });
}

bool oshioki_ledger_remove_safely(void) {
    return Safely(^{ oshioki_ledger_remove(); });
}
