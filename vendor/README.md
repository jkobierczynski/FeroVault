# Vendored crates

## hudsucker

`hudsucker/` is hudsucker 0.25.0 from crates.io (MIT OR Apache-2.0, licence
files included) with one change, in `hudsucker.patch`: a `should_tunnel`
hook on `HttpHandler` (step 1e0 in docs/PLAN.md).

Without it, hudsucker opens a TCP connection to the real host for every
`CONNECT` it does not intercept: when `should_intercept_connect` or
`should_intercept_tls` returns false, and when the bytes after `CONNECT` are
neither TLS nor `GET `. The handler cannot stop that, so an offline proxy
could still reach the internet (spike 0b, finding 4). The hook is asked
before any such connection, with the first bytes the client sent; if it
returns false, the client connection is closed. The default is true, so
behaviour is unchanged for handlers that do not use it.

The root `Cargo.toml` uses it through `[patch.crates-io]`, and excludes
`vendor/` from the workspace, so our lints and formatting do not apply to
it. CI (`ci/check-vendor.sh`) checks that this directory is exactly the
published 0.25.0 plus the patch. `crates/proxy/tests/tunnel_hook.rs` checks
that a handler refusing tunnels causes no upstream connection.

When upstream releases a hook, remove this directory and the
`[patch.crates-io]` entry and use the release.

To change the patch: edit `hudsucker/`, format the edited files with
`rustfmt +nightly --edition 2024` (upstream uses nightly options), and
regenerate `hudsucker.patch` against the published crate.
