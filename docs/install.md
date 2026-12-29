# Install Oshioki

Install on each machine that runs sudo and each Mac that approves requests.
The browser login helper can be used on its own; it does not require sudo setup.

## Windows 11 x64

Follow the [Windows MSI and pairing guide](windows.md) to verify the signed
release, install the service, allow a Windows account and pair a Mac. Keep
administrator access independent of Oshioki. The service runs as SYSTEM and
refuses commands when the Mac cannot approve them.

## macOS

Apple Silicon packages are available through Homebrew:

```sh
brew install epsalmond/oshioki/oshioki
```

Next, choose [local sudo](local-sudo.md), [remote sudo](remote-sudo.md),
[phone approval](phone-enrollment.md), [Codex or Claude Code browser
approvals](harness-approvals.md), or [Google login](browser-ceremony-relay.md).

Run setup helpers as your logged-in user. They request sudo when needed.
Mac identity creation and Touch ID require a graphical login session with an
unlocked login keychain.

## What setup verifies

Start from a trusted package or checkout. Homebrew files and source builds
belong to your account. Local checksums cannot establish their origin if
someone has already replaced the files and their checksums. If you suspect
that happened, verify the [release](releases.md) independently and reinstall
before running setup.

The administrator prompt can show `/bin/bash` for laptop setup or
`/usr/bin/python3` for phone setup. Look for the setup name and action
near the start of the command. The full command includes verification code
and SHA-256 digests. Setup checks the inputs against those digests before applying them.
If a check fails, investigate the change and restart from a trusted copy.
Running `sudo install-oshioki-hook` directly skips this setup check. The
installer runs under `/bin/bash -p` and pins `PATH` to standard system
directories (`/usr/bin:/bin:/usr/sbin:/sbin`) rather than searching the
caller's `PATH`, so Homebrew or user-writable tool directories are not used
for helper commands. For manual maintenance, still run a trusted, root-owned
copy by full path (such as `/usr/share/oshioki/install-oshioki-hook` on
Debian) rather than executing directly out of a user-writable Homebrew tree.

## Debian or Ubuntu

On amd64, follow the [signed apt repository guide](apt-repository.md) to
install `ca-certificates`, `curl`, and `gpg`, verify the archive key, and
install Oshioki.

For a one-time install without configuring the repository, download the amd64
`.deb` from a [release](https://github.com/epsalmond/oshioki/releases), then:

```sh
sudo apt install ./oshioki_X.Y.Z_amd64.deb
```

A package installed this way gets no updates from apt until you add the
repository.

The package includes the sudo hook, plugin, PAM module, server, phone setup
helper, browser relay, and the opt-in `oshioki-google-login-setup` and
`oshioki-browser-service` commands. Python 3 is installed as a runtime
dependency (3.9 or newer) for these commands. It does not include the Linux
native agent or laptop setup helper; use a source build for those.

The package installs `oshioki` outside `PATH`. To see the available commands
and check GitHub for a newer release before activating sudo approval, run
these commands as your regular user.

```sh
/usr/share/oshioki/oshioki --help
/usr/share/oshioki/oshioki check-update
```

You can set up [browser approvals for Codex or Claude Code](harness-approvals.md)
with this executable without activating sudo approval.

The package from this revision prepares a preconfigured host without
activating the approval plugin, even with a pinned device. Explicit
[activation](#activate-a-manually-configured-sudo-host) is required. The
separate PAM opt-in and [older package behavior](update.md#debian-or-ubuntu)
still matter on reinstall. Continue with [remote sudo](remote-sudo.md) or
[phone approval](phone-enrollment.md). For Google login on this host, follow
the [Google Cloud CLI login](browser-ceremony-relay.md) instructions. Its
wrapper and background services remain opt-in.

## From source

Install Rust through rustup. This checkout selects its pinned toolchain.
On Debian or Ubuntu, install the build tools and PAM headers first.

```sh
sudo apt install build-essential pkg-config libpam0g-dev
```

From the checkout root, build the workspace.

```sh
cargo build --locked --release --workspace
```

The binaries are under `target/release`. For local sudo, keep a second root
shell open for recovery and run setup as your regular user.

```sh
scripts/oshioki-laptop-setup --local
```

On Linux, run the command setup prints in a separate terminal and keep it
open for approvals. See [Run the agent](native-agent.md#run-the-agent) and
[verify sudo](local-sudo.md#use-and-verify) before closing the root shell.

### Source installer checksums

Local setup creates a missing `target/release/SHA256SUMS` for the hook and
plugin only. It preserves an existing manifest. For a manual install, before
using contextual PAM, or after rebuilding previously hashed binaries, create
the full manifest from the trusted workspace build. Investigate unexpected
checksum mismatches before replacing any hashes.

On Linux:

```sh
(cd target/release && sha256sum oshioki liboshioki_plugin.so liboshioki_pam.so > SHA256SUMS)
```

On macOS:

```sh
(cd target/release && shasum -a 256 oshioki liboshioki_plugin.dylib liboshioki_pam.dylib > SHA256SUMS)
```

Then use `scripts/install-oshioki-hook` wherever a guide uses the packaged
installer. Hashes must describe the binaries from this build.

## Activate a manually configured sudo host

Use this after the phone or remote guide has configured the host and pinned
a device. Keep a second root shell open until verification succeeds.

The installer is `install-oshioki-hook` on Homebrew,
`/usr/share/oshioki/install-oshioki-hook` on Debian, or
`scripts/install-oshioki-hook` in a checkout. On macOS, prefer
`oshioki-laptop-setup` or a root-owned copy when running the installer with
`sudo` (see [what setup verifies](#what-setup-verifies)). For Debian:

```sh
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --dry-run --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch-status
sudo -k
sudo true
```

The final command must produce and complete an approval. A successful
`oshioki test` checks delivery and signing, but does not prove sudo integration.

Installation and refresh require root ownership and no group or other write
permission on the helper, the plugin and every directory leading to them.
Symlinks are refused. Check the named path before retrying, especially on
Debian systems with group-writable `/usr/local` or Macs with Homebrew-managed
directories. Keep a recovery shell open and review who uses the directory
before changing ownership or permissions. Restore trusted binaries from the
release if someone else could have replaced them.

On Debian, if the installer refuses an unsafe path before making changes,
the package upgrade still configures the server. The existing hook and
plugin stay at their previous versions. Review each reported directory
before using the suggested repair commands, then run the printed
`--prelaunch --refresh-only` command as root to update the installed files
without activating a previously inactive plugin.

The installer preserves the device registry and leaves approval disabled
while it is empty. Devices enrolled as `secure-enclave` or `webauthn` qualify
for the managed passwordless rule. The operator checks this reported kind
at enrollment. While the rule is present, software devices cannot approve
commands, even alongside an eligible device. Software-only installs without
the rule retain the normal sudo password. Use the default
`/etc/sudoers.d/oshioki` path. The hook cannot detect a custom sudoers
directory or passwordless grants in other files.
The opt-in [PAM mode](local-sudo.md#sudo-authentication-through-pam) uses
sudo's authentication and timestamp behavior instead.

When `/etc/sudoers.d/oshioki` already grants passwordless sudo to an account,
direct `--prelaunch` refuses to drop or reassign that rule if neither
`OSHIOKI_SUDO_USER` nor `SUDO_USER` matches the existing owner. Set
`OSHIOKI_SUDO_USER=<user>` to keep the rule, or pass `--allow-sudo-user-change`
with `--prelaunch` (without `--refresh-only`) to intentionally reassign or
remove it.

The passwordless rule is written only after root's `sudo -V` prints
`Oshioki approval plugin version X.Y.Z`, which proves that this sudo loads
the plugin. Without that line the installer writes no rule, removes an
existing one, and exits with status 3. Sudo then keeps its password path.
`--prelaunch-status` reports `plugin loaded: yes` or `no` from the same check
and fails when a rule exists without a loaded plugin.

## Supported sudo

The approval plugin requires Todd Miller's sudo ([sudo.ws](https://www.sudo.ws))
1.9 or newer with approval-plugin support. macOS ships it, as does the
Debian and Ubuntu `sudo` package.

[sudo-rs](https://github.com/trifectatechfoundation/sudo-rs) is the default
`sudo` on Ubuntu 25.10 and later. It reads `/etc/sudoers.d` but has no
plugin API and ignores `/etc/sudo.conf`, so the plugin can never run there.
The installer detects sudo-rs from `sudo -V`, refuses the plugin lane, and
removes its passwordless rule.

Switching the `sudo` alternative back to classic sudo is not enough. The
sudo-rs binaries stay installed and setuid root (`/usr/bin/sudo-rs`,
`/usr/lib/cargo/bin/sudo`), and they still honour a `NOPASSWD` rule without
running the plugin. The installer therefore refuses the passwordless rule
whenever sudo-rs is installed, whichever `sudo` is selected. To use the
plugin lane on such a host, install classic sudo, remove the `sudo-rs`
package, and re-run the installer. The contextual
[PAM mode](local-sudo.md#sudo-authentication-through-pam) may work with
sudo-rs, but it has not been validated.

On Debian and Ubuntu, the package also enables `oshioki-sudo-reconcile.path`.
It watches `/etc/sudo.conf`, the `sudo` alternative, `/usr/bin/sudo`, and
the sudo-rs paths. On any change it runs
`install-oshioki-hook --reconcile-plugin-rule`, which repeats the proof and
removes the passwordless rule if the proof fails. It never writes the rule;
re-run `--prelaunch` to restore it once the host qualifies again.
