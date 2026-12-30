# Contributing to FeroVault

## Build and test

You need the stable Rust toolchain. The minimum supported version is the
`rust-version` in `Cargo.toml`.

```sh
cargo build --workspace
cargo test --workspace
```

Before sending a change, run the same checks as CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check      # cargo install cargo-deny
cargo audit --deny warnings    # cargo install cargo-audit
```

CI runs these on Linux (x86_64 and arm64), macOS and Windows, and builds
with the minimum supported Rust version.

## Rules for changes

- **Pull requests only.** `main` is protected; every change goes through a
  pull request with green CI.
- **One step per pull request.** Work follows the steps in
  [docs/PLAN.md](docs/PLAN.md). Name the step in the pull request title, for
  example `1c: URL normalisation`.
- **Licence header.** Every `.rs`, `.ts` and `.js` file starts with this
  header in its first three lines:

  ```rust
  // SPDX-License-Identifier: GPL-3.0-or-later
  ```

- **Dependencies.** New crates must have a GPL-3.0-compatible licence and
  come from crates.io. `deny.toml` holds the allowlist; adding a licence to
  it needs the maintainer's approval.
- **No unsafe code** without a local `#[allow(unsafe_code)]` and a
  `// SAFETY:` comment explaining why it is sound.
- **No live web in tests.** Tests use local test sites and recorded
  fixtures. The replay corpus of real sites is run by hand.

## Licence

By contributing you agree that your contribution is licensed under the
GNU General Public License, version 3 or (at your option) any later
version.
