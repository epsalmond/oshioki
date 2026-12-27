# Agent guidelines

If `.local/AGENTS.md` exists and is readable, read it after this file. It holds
private instructions for this machine and is never committed. In a linked
worktree it is in the main checkout:

```sh
cat "$(git rev-parse --path-format=absolute --git-common-dir)/../.local/AGENTS.md"
```

@.local/AGENTS.md

- Oshioki controls sudo. A change must never leave someone without a way to
  use sudo. Read the [compatibility contract](docs/compatibility.md) before
  changing setup, packages, saved state or messages between components.
- Test sudo, setup and upgrades in a container or a
  [macOS VM](CONTRIBUTING.md#the-oshioki-window-in-a-macos-vm), not on the
  machine you are working on.
- This repository is public. Keep private hostnames, paths and personal details
  out of files, commits, issues and pull requests.
- Never describe an unpublished vulnerability in public. Follow the
  [security policy](SECURITY.md#reporting-a-vulnerability).
- Commits must be signed.
- Get [design changes](docs/design-prototypes.md) approved in the prototype
  first.

[Contributing](CONTRIBUTING.md) lists the checks to run.
