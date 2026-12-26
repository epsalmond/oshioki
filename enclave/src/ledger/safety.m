// Keep an AppKit exception in Ledger from escaping into approval or Swift.
#import <AppKit/AppKit.h>
#include "boundary.h"

static void HideLedger(void) {
    @try {
        Class ledger = NSClassFromString(@"OshiokiLedgerWindow");
        for (NSWindow *window in NSApp.windows) {
            if ([window isKindOfClass:ledger]) [window orderOut:nil];
        }
    } @catch (NSException *exception) {
        (void)exception;
    }
}

static bool Safely(void (^operation)(void)) {
    @try {
        operation();
        return true;
    } @catch (NSException *exception) {
        (void)exception;
        HideLedger();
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

#ifdef OSHIOKI_LEDGER_TEST
bool oshioki_ledger_catches_test_exception(void) {
    return !Safely(^{ [NSException raise:NSInternalInconsistencyException format:@"test"]; });
}
#endif
