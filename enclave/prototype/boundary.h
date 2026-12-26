// The boundary to the Ledger prototype's control panel. Only the `prototype`
// feature builds it, so no release contains it. Main thread only; pointers are
// valid only during the call.
#ifndef OSHIOKI_PROTOTYPE_BOUNDARY_H
#define OSHIOKI_PROTOTYPE_BOUNDARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    // Starts a new group when it is not null.
    const char *group;
    const char *label;
    // Pressed with Control and Command.
    const char *key;
} OshiokiPrototypeButton;

// Reports a button by its index, or -1 when the user closes the panel or quits.
typedef void (*OshiokiPrototypePress)(int32_t button);

void oshioki_prototype_open(const char *title, const char *subtitle, const OshiokiPrototypeButton *buttons,
                            size_t count, OshiokiPrototypePress press);
void oshioki_prototype_update(const char *status, const bool *enabled, size_t count);
// Draws the panel as last updated, without needing it on screen.
bool oshioki_prototype_render(const char *path, bool dark);

// For the headless test. These look only at this process's hidden windows.
bool oshioki_prototype_click(const char *button);
bool oshioki_prototype_shows(const char *text);
bool oshioki_prototype_anything_on_screen(void);

#endif
