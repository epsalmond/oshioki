# Install Oshioki

Install Oshioki on each machine running `sudo` / Windows elevation and on each
Mac approving requests.

## macOS (Apple Silicon)

```sh
brew install epsalmond/oshioki/oshioki
```

Next: [local sudo](local-sudo.md), [remote sudo](remote-sudo.md),
[browser enrollment](phone-enrollment.md), [Codex/Claude approvals](harness-approvals.md),
or [Google CLI login](browser-ceremony-relay.md). Run setup helpers as your
logged-in user in a graphical Terminal session.

## Debian or Ubuntu

On amd64, use the [signed apt repository](apt-repository.md) for automatic `apt upgrade`
updates, or install a one-time `.deb` from
[releases](https://github.com/epsalmond/oshioki/releases):

```sh
sudo apt install ./oshioki_X.Y.Z_amd64.deb
```

The package installs `/usr/share/oshioki/oshioki`, the sudo plugin, PAM module,
server, phone setup helper, and browser relay. It does **not** activate sudo
until you enroll a device and run activation below.

## Windows 11 x64

Follow the [Windows guide](windows.md) to install via PowerShell 7 (`osudo`,
`OshiokiElevation`, and Desktop UAC) and pair a Mac and/or phone. Always keep
an independent local administrator account for recovery.

## From source

Install Rust via rustup (the repo pins its toolchain). On Debian/Ubuntu, install
build dependencies first:

```sh
sudo apt install build-essential pkg-config libpam0g-dev
cargo build --locked --release --workspace
```

Keep a second root shell open, then run `scripts/oshioki-laptop-setup --local`.
Before using manual `scripts/install-oshioki-hook` or contextual PAM from a
source build, generate `target/release/SHA256SUMS`:

```sh
# Linux
(cd target/release && sha256sum oshioki liboshioki_plugin.so liboshioki_pam.so > SHA256SUMS)
# macOS
(cd target/release && shasum -a 256 oshioki liboshioki_plugin.dylib liboshioki_pam.dylib > SHA256SUMS)
```

## Setup verification

Start from a trusted package or checkout. The setup helpers
(`oshioki-laptop-setup`, `oshioki-phone-setup`) verify SHA-256 checksums for
scripts, binaries, and config before applying changes under `sudo`. For direct
`install-oshioki-hook` maintenance, run a root-owned copy by full path (such as
`/usr/share/oshioki/install-oshioki-hook` on Debian).

## Activate a manually configured sudo host

After enrolling a device and verifying `sudo oshioki test`, keep a second root
shell open and activate sudo (substitute `install-oshioki-hook` on Homebrew or
`scripts/install-oshioki-hook` from source):

```sh
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --dry-run --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch-status
sudo -k && sudo true
```

Notes:
- The helper, plugin, and all parent directories must be root-owned and not
  group- or world-writable (symlinks refused).
- The managed `NOPASSWD` rule is written only for `secure-enclave` or `webauthn`
  devices after `sudo -V` confirms the plugin loads.
- Pass `--allow-sudo-user-change` with `--prelaunch` if intentionally changing
  or removing an existing managed sudoers user.
- For sudo's normal timestamp and password behavior instead of per-command
  approvals, use [contextual PAM](local-sudo.md#sudo-authentication-through-pam).

## Supported sudo

The approval plugin requires classic Todd Miller `sudo` 1.9+ (`sudo.ws`).

`sudo-rs` (default on Ubuntu 25.10+) has no plugin API and ignores
`/etc/sudo.conf`. The installer refuses the plugin lane whenever `sudo-rs` is
installed, even if classic `sudo` is selected as the default alternative. To
use the plugin lane on Ubuntu 25.10+, install classic `sudo`, remove the
`sudo-rs` package, and re-run `--prelaunch`. On Debian/Ubuntu,
`oshioki-sudo-reconcile.path` automatically removes the managed `NOPASSWD` rule
if the plugin stops loading.
