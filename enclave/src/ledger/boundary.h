// The whole boundary between Rust and the Ledger's Swift interface. Keep the
// structs aligned with ledger.rs, which checks their sizes when it compiles.
//
// Every function runs on the main thread. Every pointer passed in is valid
// only during the call, so Swift copies what it keeps. Strings are UTF-8,
// NUL-terminated and already escaped. A null string means "absent".
#ifndef OSHIOKI_LEDGER_BOUNDARY_H
#define OSHIOKI_LEDGER_BOUNDARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    OSHIOKI_LEDGER_LOCKED,
    OSHIOKI_LEDGER_UNLOCKING,
    // A request has the user's attention. The window gives up the keyboard.
    OSHIOKI_LEDGER_APPROVAL,
    OSHIOKI_LEDGER_REFUSED,
    OSHIOKI_LEDGER_UNREADABLE,
    OSHIOKI_LEDGER_UNLOCKED,
    OSHIOKI_LEDGER_HANDOFF,
};

// Requests to the owner of the state. None of them changes what is shown,
// except that a lock also clears the window at once.
enum {
    OSHIOKI_LEDGER_REQUEST_UNLOCK,
    OSHIOKI_LEDGER_REQUEST_LOCK,    // a: the reason below
    OSHIOKI_LEDGER_REQUEST_CHANGE,  // a: the setting's index, b: the new value
    OSHIOKI_LEDGER_REQUEST_DELETE,  // already confirmed
    OSHIOKI_LEDGER_REQUEST_RESET,   // already confirmed
    OSHIOKI_LEDGER_REQUEST_ACTIVE,  // the user is still reading
    OSHIOKI_LEDGER_REQUEST_OPEN,
    OSHIOKI_LEDGER_REQUEST_REVIEW,  // a and b: low and high token bits
    OSHIOKI_LEDGER_REQUEST_SKIP,
    OSHIOKI_LEDGER_INSTALL_FAILED,
    OSHIOKI_LEDGER_FOCUS,
    OSHIOKI_LEDGER_APPROVAL_CLOSED,
    OSHIOKI_LEDGER_REQUEST_PREFERENCES,
};

enum {
    OSHIOKI_LEDGER_LOCK_BUTTON,
    OSHIOKI_LEDGER_LOCK_CLOSED,
    OSHIOKI_LEDGER_LOCK_FOCUS,
    OSHIOKI_LEDGER_LOCK_SCREEN,
    OSHIOKI_LEDGER_LOCK_SLEEP,
    OSHIOKI_LEDGER_LOCK_DISPLAY_SLEEP,
    OSHIOKI_LEDGER_LOCK_USER_SWITCH,
    OSHIOKI_LEDGER_LOCK_SHUTDOWN,
};

enum {
    OSHIOKI_LEDGER_TONE_PLAIN,
    OSHIOKI_LEDGER_TONE_GOOD,
    OSHIOKI_LEDGER_TONE_ALERT,
    OSHIOKI_LEDGER_TONE_CAUTION,
};

typedef struct {
    const char *title;
    const char *message;
} OshiokiLedgerMessage;

typedef struct {
    const char *title;
    const char *message;
    const char *confirm;
} OshiokiLedgerConfirmation;

typedef struct {
    const char *label;
    const char *value;
    const char *note;
    const char *symbol;
} OshiokiLedgerRow;

typedef struct {
    const char *title;
    const char *note;
    const OshiokiLedgerRow *rows;
    size_t row_count;
} OshiokiLedgerGroup;

typedef struct {
    const char *title;
    const char *symbol;
    const OshiokiLedgerGroup *groups;
    size_t group_count;
} OshiokiLedgerCard;

typedef struct {
    uint64_t id;
    const char *day;
    const char *time;
    const char *row_title;
    const char *row_summary;
    const char *title;
    const char *statement;
    const char *command_label;
    const char *command;
    const char *symbol;
    const OshiokiLedgerRow *rows;
    size_t row_count;
    int32_t tone;
} OshiokiLedgerReceipt;

typedef struct {
    const char *label;
    // Asked before the change when its title is not null.
    OshiokiLedgerConfirmation confirmation;
    uint16_t value;
} OshiokiLedgerChoice;

typedef struct {
    const char *label;
    const char *help;
    // A setting without choices is a switch whose value is 0 or 1.
    const OshiokiLedgerChoice *choices;
    size_t choice_count;
    uint16_t value;
} OshiokiLedgerSetting;

typedef struct {
    const char *const *notices;
    size_t notice_count;
    const OshiokiLedgerReceipt *receipts;
    size_t receipt_count;
    // Shown when there are no receipts at all.
    OshiokiLedgerMessage empty;
    const OshiokiLedgerCard *cards;
    size_t card_count;
    OshiokiLedgerMessage no_connections;
    const char *connections_note;
    const OshiokiLedgerSetting *settings;
    size_t setting_count;
} OshiokiLedgerContents;

typedef struct {
    int32_t state;
    OshiokiLedgerMessage message;
    // Null when the message offers no button.
    const char *action;
    // Present only when unlocked.
    const OshiokiLedgerContents *contents;
    uint64_t handoff;
} OshiokiLedgerScreen;

// Copy that never changes and is never private.
typedef struct {
    const char *title;
    const char *sections[3];
    const char *lock;
    const char *locked;
    const char *cancel;
    const char *search;
    // The first entry of each list means "any".
    const char *const *outcomes;
    size_t outcome_count;
    const char *const *services;
    size_t service_count;
    OshiokiLedgerMessage no_matches;
    // What the window shows once it has locked itself.
    OshiokiLedgerMessage locked_message;
    OshiokiLedgerMessage approval_waiting;
    const char *unlock;
    const char *delete_label;
    const char *delete_help;
    OshiokiLedgerConfirmation delete_confirmation;
    OshiokiLedgerConfirmation reset_confirmation;
    const uint8_t *logo;
    size_t logo_size;
} OshiokiLedgerCopy;

typedef struct {
    void (*request)(int32_t kind, int32_t a, int32_t b);
    // Whether a receipt of the contents last applied matches the search.
    bool (*matches)(size_t receipt, const char *text, size_t outcome, size_t service);
} OshiokiLedgerCallbacks;

// What an offscreen render shows. It uses the same window, never on screen.
typedef struct {
    double width;
    double height;
    const char *search;
    size_t selected;
    size_t outcome;
    int32_t section;
    // Non-zero opens the native Safety filter & openers subview in a preview
    // state for offscreen renders (1: Jev, 2: Jev advanced + test ok,
    // 3: Claude CLI, 4: error banner).
    int32_t preferences_preview;
    bool dark;
    // The first confirmation the section offers is open.
    bool confirming;
    // A narrow window shows the receipt instead of the list.
    bool reading;
    bool reduce_motion;
} OshiokiLedgerRender;

// ledger.rs asserts the same numbers.
_Static_assert(sizeof(OshiokiLedgerConfirmation) == 24, "confirmation layout");
_Static_assert(sizeof(OshiokiLedgerRow) == 32, "row layout");
_Static_assert(sizeof(OshiokiLedgerGroup) == 32, "group layout");
_Static_assert(sizeof(OshiokiLedgerCard) == 32, "card layout");
_Static_assert(sizeof(OshiokiLedgerReceipt) == 104, "receipt layout");
_Static_assert(sizeof(OshiokiLedgerChoice) == 40, "choice layout");
_Static_assert(sizeof(OshiokiLedgerSetting) == 40, "setting layout");
_Static_assert(sizeof(OshiokiLedgerContents) == 104, "contents layout");
_Static_assert(sizeof(OshiokiLedgerScreen) == 48, "screen layout");
_Static_assert(sizeof(OshiokiLedgerCopy) == 232, "copy layout");
_Static_assert(sizeof(OshiokiLedgerRender) == 56, "render layout");

// Without `on_screen` there is no menu bar item and the window stays hidden,
// for tests.
bool oshioki_ledger_install(const OshiokiLedgerCopy *copy, OshiokiLedgerCallbacks callbacks, bool on_screen);
void oshioki_ledger_remove(void);
void oshioki_ledger_retire(void);
void oshioki_ledger_destroy_window(void *window, void *status_item, void *observer);
void oshioki_ledger_apply(const OshiokiLedgerScreen *screen);
void oshioki_ledger_open(void);
void oshioki_ledger_open_ready(void);
void oshioki_ledger_sheet_ended(bool touched);
void oshioki_ledger_approval_waiting(void);
void oshioki_ledger_approval_closed(bool has_viewer);
void oshioki_ledger_restore_detached(void);
void oshioki_ledger_lock(void *controller, int32_t reason);
bool oshioki_ledger_install_safely(const OshiokiLedgerCopy *copy, OshiokiLedgerCallbacks callbacks, bool on_screen);
bool oshioki_ledger_apply_safely(const OshiokiLedgerScreen *screen);
bool oshioki_ledger_open_safely(void);
bool oshioki_ledger_open_ready_safely(void);
bool oshioki_ledger_sheet_ended_safely(bool touched);
bool oshioki_ledger_approval_waiting_safely(void);
bool oshioki_ledger_approval_closed_safely(bool has_viewer);
bool oshioki_ledger_restore_detached_safely(void);
bool oshioki_ledger_lock_safely(void *controller, int32_t reason);
bool oshioki_ledger_remove_safely(void);

// The history worker supplies a view, never its authentication context or key.
// A null screen mounts in Ledger. Otherwise the host is a new panel.
typedef void (*OshiokiHistoryCancel)(void *state);
void *oshioki_history_host(void *sensor, void *screen, const uint8_t *logo, size_t count,
                           OshiokiHistoryCancel cancel, void *state);
void oshioki_history_detach(void *sensor);

// Implemented only in the offscreen test build.
void oshioki_test_approval_after_ledger_failure(void);

// Safety filter & session openers callbacks implemented in Rust (Keychain and
// Touch ID signing stay strictly on the Rust side).
typedef char *(*OshiokiPrefsLoad)(void);
typedef char *(*OshiokiPrefsSave)(const char *json, const char *api_key);
typedef char *(*OshiokiPrefsTest)(const char *json, const char *api_key);
typedef void (*OshiokiPrefsFree)(char *ptr);

void oshioki_preferences_install(OshiokiPrefsLoad on_load, OshiokiPrefsSave on_save,
                                 OshiokiPrefsTest on_test, OshiokiPrefsFree on_free);
void oshioki_preferences_show(bool stop_on_close);

bool oshioki_ledger_render(const OshiokiLedgerCopy *copy, OshiokiLedgerCallbacks callbacks,
                           const OshiokiLedgerScreen *screen, OshiokiLedgerRender options, const char *path);
bool oshioki_ledger_render_menu_bar(const char *path, bool dark);

#endif
