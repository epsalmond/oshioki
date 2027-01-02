# Design prototypes

A prototype is a small program that runs Oshioki's real interface code on
invented data, so a design can be clicked and typed through before it ships.
Prototypes are how design changes and visual features are approved.

## Run one

From a source checkout:

```sh
scripts/prototype list
scripts/prototype ledger-terminal
```

| Name | Shows | Runs on |
| --- | --- | --- |
| `browser` | Browser setup, pending requests and passkey decisions | Any modern browser |
| `ledger-terminal` | Oshioki with sample history in a terminal | macOS and Linux |
| `ledger-mac` | Oshioki with sample history in a Mac window | macOS |
| `approval-window` | The [Touch ID approval window](mac-approvals.md) | macOS with Touch ID |

Open the real Oshioki window from its menu bar icon or with `oshioki-agent ui`.
The prototypes below run the same interfaces with sample history.

The `ledger` prototypes simulate every unlock and request. They use no Touch
ID, keys, agent, socket, network or saved history, and forget every change on
exit. `approval-window` is different: it asks for a real touch and signs its
sample request with a throwaway key. Use `scripts/prototype approval-window long`
to review a folder change, group settings and a changed root folder at the
end of a scrolling command. Check that every line is readable before
Touch ID becomes available.

Both `ledger` prototypes offer a simulated touch on opening when history is
readable and no approval is waiting. After a cancelled touch or a relock,
choose Unlock to try again. Both start with ordinary sample history. Name a scenario for
other data, for example `scripts/prototype ledger-terminal difficult`:
`everyday`, `difficult`, `busy`, `no-history`, `recording-off`,
`recording-stopped`, `not-recorded` or `unreadable`.

### Browser

Run `scripts/prototype browser approvals.html` and open the new file in a browser.
Choose a scenario at the bottom. Open each request, check the identity or exact
input, then make a decision and select the **Oshioki** mark to return. **Refresh** brings back
the sample requests. **First use** simulates enrollment and notification setup.
Try a narrow screen and dark mode. The prototype uses the actual templates,
styles and review formatters, covering sudo commands, contextual PAM,
`sudoedit` file edits, Codex/Claude tool permissions, and Windows Desktop UAC
(`uac-signed`, `uac-unsigned-internet`, and `uac-com`). Expand **Environment**
before approving a command, check the partial-command warning for sudo
authentication, and compare the exact tool input with the agent description. It runs offline with no real keys, notifications
or permissions. After `npm ci --prefix server/web` and installing Playwright
Chromium, run `node scripts/test-browser-prototype.mjs approvals.html screenshots`
to check the scenarios and capture the pages at three widths. Set
`OSHIOKI_BROWSER_ENGINE=webkit` or `OSHIOKI_BROWSER_ENGINE=firefox` to
repeat the walkthrough with another installed Playwright engine. Use a
different screenshot directory for each run.

Compare [the 0.7 command review](images/browser-sudo-0.7.png) with
[the 0.8 command review](images/browser-sudo.png) for the same sample.
Check the arguments and open **Environment** to review both variables.

### Mac window

The window and menu bar use the shipping interface. The unlock screen shows a
mock sensor. Choose **Preview terminal Touch ID** in the prototype controls to
open the terminal’s panel, then **Cancel** to close it. The controls also
end the simulated touch, make a request arrive, lock Oshioki, or switch scenario.

### Terminal

The strip along the bottom is not part of the design. Press Ctrl-P to see its
controls, then the key for one: accept or cancel a touch, make a request
arrive, lock the screen, switch scenario, or preview a narrow terminal.
Switching to another window locks Oshioki if your terminal reports it. The
strip says "focus reports work" once it has.

An interrupted simulated unlock opens the approval after ten seconds unless
you review or explicitly skip it first.

The terminal version is used from the keyboard only. Its own keys:

| Key | Does |
| --- | --- |
| Return | Unlock, open details, or change a setting |
| ↑ ↓, Page Up, Page Down, Home, End | Move, or scroll open details |
| 1 2 3, Tab, Shift-Tab | Change section |
| / | Search. Return keeps the search and Esc clears it |
| o, s | Filter by outcome or service |
| ← → | Change how long receipts are kept, or move between Cancel and confirm |
| Esc | Go back, show everything again, or cancel |
| Ctrl-R, Ctrl-S | Review or skip a request that interrupted an unlock |
| Ctrl-L | Lock |
| q, Ctrl-C | Quit |

### Render a review gallery

To capture screenshots and assemble an offline dark-mode review page in one
step:

```sh
scripts/prototype render OUT_DIR [--theme dark|light|both] [--browser-only|--mac-only|--gallery-only]
```

By default it renders in dark mode (`--theme dark`), captures the browser
prototype across phone and desktop widths (after `npm ci --prefix server/web`
and installing Playwright Chromium), and on macOS also renders the approval and
Ledger windows. It writes a self-contained `OUT_DIR/index.html` linking the
rendered PNGs, `browser/approvals.html`, and any optional `vm/` evidence placed
under `OUT_DIR`.

- `--theme dark|light|both` chooses which colour scheme to keep (for `--theme both`,
  browser screenshots are split into `browser/screenshots/dark` and
  `browser/screenshots/light`).
- `--browser-only` renders only the browser prototype and `index.html`.
- `--mac-only` renders only `approval-window` and `ledger-mac` on macOS.
- `--gallery-only` regenerates `OUT_DIR/index.html` from already rendered
  directories, for example after combining browser and macOS renders.

## Get a design approved

A change to layout, wording, interaction or visual style updates the prototype
in the same PR. If no prototype covers that part of Oshioki, add one or agree
on another way to show it with the maintainer first.

The PR includes:

- the exact command that opens the prototype,
- the scenarios to try and what to look for in each,
- screenshots from before and after.

Eric, the maintainer, approves the design by using the prototype himself at a
named commit. The approval is recorded on the PR with that commit, for example:

> Design approved at `1a2b3c4`, using `scripts/prototype ledger-terminal`.

A later commit that changes what people see or how it behaves needs approval
again. One that does not, such as a refactor or a test, keeps the approval.

Tests check the parts of a design that a machine can. `scripts/test-prototype`
drives the terminal version. On a Mac, `scripts/test-mac-ledger-window` and
`scripts/test-mac-approval-window` check the two windows without showing them.

Design approval does not replace code review, tests or the
[Touch ID checks on real hardware](../CONTRIBUTING.md#supervised-acceptance).
The `ledger` prototypes simulate their unlocks, so they prove nothing about real
ones.
