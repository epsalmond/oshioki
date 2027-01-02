# Develop Oshioki

Use Rust through rustup (the checkout pins its toolchain), Node.js/npm for
browser tests, and Python 3 for setup tests. Linux needs `libpam0g-dev`.
Docker with Compose is required for the full end-to-end suite; `nats-server`
is required for the browser relay suite.

## Everyday loop

```sh
scripts/dev build
scripts/dev test --quick
```

`build` builds the workspace and runs browser unit tests. `--quick` runs
Rust tests, Clippy, browser vectors, and installer/setup checks on the host.
Linux-only checks report a skip elsewhere. On macOS, use `TMPDIR=/tmp` if
Unix-socket tests exceed the platform's socket path limit.

Choose additional checks for the behavior changed:

| Command | Exercises |
| --- | --- |
| `scripts/dev test --browser` | Browser protocol against local NATS and SQLite |
| `scripts/dev test` | Quick checks plus disposable Compose and real Linux sudo integration |
| `scripts/test-browser-relay` | Google ceremony orchestration, authenticated NATS, and subprocess cleanup with fake provider/device boundaries |
| `scripts/test-mac-approval-window` | Offscreen Mac layout, Escape, environment disclosure, and when Touch ID can start. Uses no keys or live prompts. |
| `scripts/test-mac-ledger-window` | Offscreen Mac layout, locking, search, and confirmations of the Oshioki window. Checks that its interface code cannot reach authentication or key APIs. |
| `scripts/test-pam-acceptance` | PAM integration in a disposable container |
| `scripts/test-setup-through-sudo` | Laptop and phone setup through real sudo, in a disposable container |
| `scripts/test-oshioki-phone-setup` | Phone setup with service and privilege boundaries replaced |
| `scripts/test-browser-local` | Browser enrollment, Web Push handling and passkey decisions on a private loopback broker |
| `scripts/test-tailscale-direct` | [Isolated direct HTTPS tests](docs/tailscale.md#test-without-a-tailnet) with a simulated Tailscale daemon and real requesters |
| `scripts/test-phone-broker` | Check sudo, tool and server permissions with an isolated loopback `nats-server` |
| `scripts/test-prototype` | The terminal prototype in a pseudo-terminal (needs `cargo build -p oshioki-agent --examples`) |

The automated sudo tests run in containers; they do not install a plugin on
your host. Failed full-suite runs retain their state path and Compose logs.

## Keep a development server running

```sh
scripts/dev up --state-dir /path/to/dev-state
scripts/dev status
scripts/dev down
```

The server is at `http://127.0.0.1:8443`. An explicit state directory survives
`down`; without one, setup creates temporary state and removes it on shutdown.
The wrapper handles rootful/rootless Docker UID mapping. Direct Compose users
must set `OSHIOKI_UID` themselves (host UID for rootful Docker, 0 for rootless).

## Before a PR

Run `cargo fmt --check` and `scripts/dev test --quick`, plus the relevant checks
above. Update the affected journey or reference when behavior changes.

Changes to layout, wording, interaction or visual style are approved in an
interactive prototype first. Follow [design prototypes](docs/design-prototypes.md).

Public protocol and persistence changes follow the
[compatibility contract](docs/compatibility.md): additive wire fields need a
golden and a matrix entry; incompatible semantics need a version and restore
plan. Keep existing v1 cryptographic domains and test vectors unchanged.

Unsafe code is limited to the enclave, sudo plugin, PAM, and Windows
(`windows/src/win.rs`, `windows/src/uac_*.rs`, and `windows-uac-cp/`)
boundaries.
Read [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## Windows

Use Windows 11 x64, the MSVC toolchain and Windows SDK, rustup and
PowerShell 7.2 or later. Build only the Windows package on Windows. The
Unix workspace includes platform-specific sudo, PAM and agent binaries.
Run these commands in elevated PowerShell on a disposable test machine.

```powershell
cargo test --locked -p oshioki-windows -p oshioki-windows-uac-cp
cargo clippy --locked -p oshioki-windows -p oshioki-windows-uac-cp --all-targets -- -D warnings
.\windows\test-msi.ps1
.\windows\build-msi.ps1
.\windows\test-release.ps1
```

The scripts fetch checksum-pinned WiX and test-only NATS archives into
`target\windows-msi`. The MSI test requires a fresh development installation
area. It creates and removes `OshiokiDev`, uses a private loopback broker
and signs only fixed `whoami` requests. Its pipe, state, registry entries
and service name are separate from a release. The release test extracts
and compares the MSI payload. Only the disposable hosted runner uses
`-HostedRunner` to install production packages and check PATH and service
removal. The Windows workflow runs for every PR and the release workflow.

For manual standard-user verification on a test host, follow the
[Windows guide](docs/windows.md) using a separate administrator and an
allowed standard user. Confirm that the latter cannot read the private
settings, that only an approved `osudo` command returns the SYSTEM SID, and
(with `-EnableUac`) that a UAC prompt auto-pushes to the Mac/browser,
auto-submits on approval, fast-fails on **Deny**, and falls back to local
password entry under **More choices** when offline. Test denial, Ctrl+C,
timeout and loss of the approver before enabling routine use.

## Changing the direct upgrade range

Keep `packaging/oldest-direct-upgrade` at the oldest stable release that
can upgrade and revert directly. Every published release from there through
the previous release must work in both directions. Raise the floor only in
the first release of a new major version (a new minor version before 1.0)
and only to the last published release of the preceding line. This keeps a
stepping stone for every user. Update the compatibility and update guides
in the same change.

With full Git history, tags and GitHub CLI access, set
`GITHUB_REPOSITORY=epsalmond/oshioki` in the environment.
`scripts/select-compat-previous-release --window` checks the rule and
prints the releases to test. Run `scripts/test-upgrade-guards` offline.
On Linux amd64, run `packaging/build-release-deb` then
`scripts/test-upgrade-packages ./oshioki_X.Y.Z_amd64.deb` with Docker and
Python 3.11 or later. The test checks each published package against its
release checksums and runs real sudo only in disposable containers.

## Package verification

`scripts/build-darwin-artifact OUTPUT_DIR` builds the Mac release, including
the browser relay, setup tools, and agent app bundle. It checks architecture,
signing, framework linkage, manifest entries, and checksums.
`CARGO_TARGET_DIR` selects an isolated build directory. `packaging/build-deb`
assembles Linux release binaries and setup tools and checks their architecture
and runtime dependencies.

The release workflow extracts each package and runs:

```sh
scripts/test-browser-relay-package /path/to/oshioki-browser-relay /path/to/SHA256SUMS --with-installers
```

This checks the shipped helper's hash, commands, private key creation, and
the extracted gcloud/service setup tools' hashes and CLI help without
contacting Google or asking for Touch ID. The separate Homebrew tap installs
the setup tools when the release archive contains them; its formula test
requires their manifest entries and checks their hashes and CLI help.

## Simulated biometric approval

Run the agent fixture without a device, broker, or installed sudo integration.

```sh
cargo test --locked -p oshioki-agent --lib --bin oshioki-agent biometric_fixture
```

Expect six library tests and one socket test, plus a second socket test on
macOS. The library scripts match, cancellation, signer refusal, screen lock,
and a late signature at the native prompt callback. It seals a contextual
sudo request, signs with a disposable in-memory key, and checks the assertion
against a test-only pin. The software identity checks cover both contextual
sudo and browser relay refusal.

The socket tests use an unnamed Unix socket pair. On macOS they also drive the
command approval prompt with a simulated screen and an explicitly software
key. No commands run. The fixture uses no real Touch ID, Keychain, or PAM
session. Keep physical acceptance separate.

## The Oshioki window in a macOS VM

Build the kit on an arm64 Mac with `scripts/mac/build-ledger-vm-kit OUT`. Share
the kit with an offline, disposable arm64 macOS guest and run `bash OUT/run`
as its logged-in desktop user. The guest needs passwordless sudo, Accessibility,
screen recording, and permission to automate Terminal. Pass scenario numbers to
run them individually. The runner installs and disables the real sudo plugin
with the repository installer. It saves each run’s evidence under
`OUT/results/run.*`. The default simulated touch appears in the Oshioki window
or the terminal’s panel. Like Apple’s sensor view, it answers only while
Oshioki is active or that window has the keyboard. Scenarios 12 and 13 also exercise the
system-sheet stand-in in a separate process, with `system-sheet` in the guest’s
touch-control directory. It can put Finder in front when it closes, matching
a focus change macOS can make when the system sheet closes. Scenario 14 checks
both embedded presentations. Terminal stays the front app while the panel holds
the keyboard. Terminal scenarios require the terminal to support Oshioki’s focus-reporting
check. Screenshots and Accessibility dumps capture what the guest can observe,
including when macOS excludes the window from captures.
Run `7-lock` in a fresh guest to check screen lock separately from display sleep.

The debug-only adapter uses fresh software signing and history keys. It tests
the app, terminal, and sudo flow around the touch, including cancellation,
focus, and expiry. It cannot test Secure Enclave key protection, fingerprint
matching, the system Touch ID sheet, the embedded system sensor view, or
authentication reuse by LocalAuthentication. Those checks need a real Mac
with Touch ID.

## Supervised acceptance

Automated provider/device substitutes do not prove physical Touch ID, Google
policy, or phone notification delivery. Use a test host with a retained root
shell for these sessions.

For a Linux Tailscale host and Mac approver:

```sh
# On the host:
scripts/dev-acceptance mac
# Follow its printed pairing command on the Mac, then on the host:
scripts/dev-acceptance test
scripts/dev-acceptance down
```

Each test sends one synthetic request. Check approval, cancellation, and expiry
separately. If you installed a real host plugin during the session,
[disable it](RUNBOOK.md#restore-ordinary-sudo) before stopping its services.

Use the [phone](docs/phone-enrollment.md) and
[Google login](docs/browser-ceremony-relay.md) guides for those acceptance
journeys. Record the build, what the person observed, and any untested path.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Oshioki, as defined in the Apache-2.0 license, is dual
licensed under the [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE)
licenses, without any additional terms or conditions.
