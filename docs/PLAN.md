# FeroVault build plan

This plan turns [DESIGN.md](DESIGN.md) into work that can be built and
reviewed one pull request at a time. It follows the design's four phases. It
adds a phase 0 for setup and a replay spike, and splits every phase into
steps that each end with a check that can be run.

No dates are set. Sizes are rough: S is about one PR of a few hundred lines,
M is one or two PRs, and L is several.

## 1. Principles

- **Replay first.** Replay is the hardest part and the one most likely to
  change the design, so it is proven before anything is built on top of it.
- **Every step ends green.** Each step merges with passing CI on Linux,
  Windows and macOS and leaves `main` usable.
- **Tests do not depend on the live web.** CI replays against local test
  sites and recorded fixtures. Live sites are only used in the manual
  replay corpus run (section 6).
- **One API.** The console, the CLI and the extension use the same versioned
  admin API through one client crate. Nothing reaches into the server's
  storage directly, except the local recovery commands.

## 2. Workspace layout

One Cargo workspace, plus the extension in its own folder.

| Crate / folder | Kind | Contents |
| --- | --- | --- |
| `crates/store` | lib | Blobs, pack files, manifests, SQLite index, refcounts, quotas, garbage collection |
| `crates/urlnorm` | lib | URL normalisation, wildcard and `re:` matching, tracking-parameter lists |
| `crates/rules` | lib | Rule TOML schema, precedence, criteria, dry run |
| `crates/proxy` | lib | Interception proxy built on hudsucker, interception policy, recorder, replay matcher, proxy modes |
| `crates/ca` | lib | Interception CA and leaf certificates (rcgen), key storage, OS certificate-store installers |
| `crates/crawler` | lib | Job queue, HTTP engine, Chromium engine, robots.txt, rate limits |
| `crates/compare` | lib | Five-step comparison, noise suggestions, alert sinks |
| `crates/api` | lib | API types and versioning, shared by server and client |
| `crates/client` | lib | API client (HTTPS and WebSocket) used by CLI and console |
| `crates/server` | bin `ferovault-server` | Service wrapper, admin API (axum), scheduler, wiring |
| `crates/cli` | bin `ferovault` | Command-line tool, including local recovery commands |
| `crates/console` | bin `ferovault-console` | egui/eframe desktop console |
| `extension/` | TypeScript | WebExtension (Manifest V3) for Chrome and Firefox |
| `tests/sites/` | fixtures | Local test sites used by end-to-end tests |
| `fuzz/` | cargo-fuzz | Fuzz targets, kept outside the workspace |

The library crates hold the logic, so it can be tested without a running
server. The `server` crate only connects them.

## 3. Candidate dependencies

Latest versions on crates.io as of 30 Dec 2026. All have licences compatible
with GPL-3.0-or-later.

| Need | Crate | Licence | Note |
| --- | --- | --- | --- |
| Interception proxy | hudsucker 0.25 | MIT OR Apache-2.0 | HTTP/2 and WebSocket; `should_intercept_connect` and `should_intercept_tls` hooks give selective decryption; HTTP/2 needs the `http2` feature |
| TLS | rustls 0.23 | Apache-2.0 OR ISC OR MIT | Upstream verification with the platform verifier |
| Certificates | rcgen 0.14 | MIT OR Apache-2.0 | CA and leaf generation |
| HTTP | hyper 1.x, reqwest 0.13 | MIT / MIT OR Apache-2.0 | reqwest for the HTTP crawl engine, through the proxy |
| Admin API | axum 0.8 | MIT | HTTPS and WebSocket |
| Index | rusqlite 0.44 | MIT | Bundled SQLite, WAL mode |
| Full-text search | tantivy 0.27 | MIT | Phase 2 |
| Hash / compression | blake3 1.8, zstd 0.14 | CC0/Apache-2.0, BSD-3-Clause | |
| Headless browser | chromiumoxide 0.9 | MIT OR Apache-2.0 | Optional Chromium engine |
| Text diff | similar 3.x | Apache-2.0 | |
| Wildcards / schedules | globset 0.4, cron 0.18 | Unlicense OR MIT, MIT OR Apache-2.0 | `globset` may be replaced by our own matcher if host/path semantics differ |
| WARC / WACZ | warc 0.4, wacksy 0.5 | MIT | wacksy is experimental: exports are checked against a second tool |
| Console | eframe 0.38 | MIT OR Apache-2.0 | |

`cargo-deny` sets the licence allowlist from the start. Every `.rs` file
starts with `// SPDX-License-Identifier: GPL-3.0-or-later`, and CI checks
that header.

## 4. Phases

### Phase 0: groundwork and replay spike

| Step | Size | Work | Done when |
| --- | --- | --- | --- |
| 0a | S | Workspace skeleton, CI (fmt, clippy, test on 3 OSes, cargo-deny, SPDX check), README, CONTRIBUTING | CI is green on an empty workspace |
| 0b | M | **Throwaway replay prototype** (`spike/`, not in the workspace): hudsucker proxy that records every intercepted exchange to disk and replays it with the network cut | The 20-site corpus (section 6) is recorded and replayed, and the results are written up |
| 0c | S | Write the spike's findings back into DESIGN.md: URL matching tiers, POST body hashing, clock freezing, sites that fail and why | Design changes are agreed and merged |

The spike is meant to be thrown away. Its value is in the findings: which
matching rules are really needed, how HTTP/2 and WebSockets behave, and
which sites cannot work.

Status: phase 0, 1a to 1d, 1e0, 1e, 1f, 2a, 2b0, 2b0b, 2b to 2f are done. Certificate trust on
macOS is not verified: CI cannot approve the trust dialog and no Mac is
available for the manual check (docs/ca-macos-check.md). The spike's results are in
[spike-0b-findings.md](spike-0b-findings.md). The changes they caused are
built into steps 1e, 1f, 2a and 2c below.

### Phase 1: core

Exit test from the design: a marked page opens with the network off.

| Step | Size | Work | Done when |
| --- | --- | --- | --- |
| 1a | M | `store`: content-addressed blobs (BLAKE3, zstd when smaller), pack files for small blobs, manifests stored as blobs, SQLite index, refcounts, crash-safe write order (blob, then manifest, then index) | Property tests: write, read, delete, crash at any point leaves a consistent store |
| 1b | S | `store`: rebuild index from the capture log and manifests; mark-and-sweep GC; pack compaction | A deleted index is rebuilt to the same state; freed bytes match the "freed if deleted" figure |
| 1c | S | `urlnorm`: normalisation, wildcards (`*`, `**`, `re:`), tracking and cache-buster parameter lists | Table-driven tests plus a fuzz target |
| 1d | M | `ca`: CA generation at install, encrypted key at rest, leaf cache, certificate-store install and remove on Windows, Linux (system store and NSS), macOS Keychain, Firefox check | Browser on each OS trusts a leaf; uninstall removes the CA |
| 1e0 | S | hudsucker patch: a hook that lets the handler refuse a `CONNECT` tunnel for a protocol other than HTTP or TLS, offered upstream and carried as a patch (`[patch.crates-io]`) until released | Test: offline, a non-TLS protocol after `CONNECT` never reaches a local listener |
| 1e | L | `proxy`: hudsucker integration; intercept only listed hosts, tunnel the rest untouched; never-intercept list; strict upstream verification with errors shown to the user; **streaming** recorder (tee to the browser and the store); record exchanges to `store`; strip cookies, authorization headers and password fields; default tracker list never archived; challenge-page detection marks captures failed | Local test sites: listed host is recorded, unlisted host is a raw tunnel (verified by certificate), upstream cert error is shown; a slow event stream reaches the browser unbuffered; a fixture challenge page is marked failed |
| 1f | L | `proxy`: replay matcher with the tiers from DESIGN.md (exact, normalised including POST body, per-site, image variants, empty answers), tier recorded per response, Range requests from full resources, clock freezing (per-site switch, off on challenge pages, CSP hash), `X-FeroVault-Capture` header, the five modes, offline leak blocking including WebSockets, other tunnelled protocols and DNS-free operation | E2E: page recorded, network namespace cut, page and sub-resources replay, also at a different device pixel ratio; no outbound connections in offline mode |
| 1g | S | Free-space reserve: recording stops before the disk is full, with an alert | Test with a small loop-mounted or quota-limited volume |
| 1h | M | `api` + `server`: admin API on its own port, localhost-only by default; service install (systemd, launchd, Windows service); config file | Server runs as a service on all 3 OSes; proxy can be stopped while the API stays up |
| 1h1 | S | Mark a page through the API: the server fetches it through the proxy and records it, even without a rule (decision during 1h) | A marked URL is in the store and replays offline |
| 1i | M | Pairing and roles: one-time code, per-device key (mTLS client certificate from a separate admin CA), viewer/archiver/admin, audit log, revocation | Revoked device is refused; extension role cannot delete |
| 1j | M | `client` + `cli`: mark, list, show, delete, mode, pair, status; local recovery commands without the API | CLI covers every phase-1 API call |
| 1k | M | `extension` (basic): set the proxy, archive this page (with cache-bypassing reload), mode per tab or site, capture-date badge | Manual test in Chrome and Firefox; automated tests with Playwright where possible |
| 1l | S | Phase 1 exit test, automated: mark a page through the API, cut the network, open it in headless Firefox through the proxy | The test passes in CI on Linux |

### Phase 2: daily use (first stable release)

Exit test: scheduled crawls run and the disk reserve holds.

Order (decision after 2h): steps 1h, 1h1, 1i and 1j of phase 1 (server and admin API, marking, pairing and roles, client and CLI) and 2h2 come before 2i, because the console needs the admin API. Each is its own PR.

| Step | Size | Work | Done when |
| --- | --- | --- | --- |
| 2a | M | `rules`: TOML schema from the design, precedence, criteria, retention, quota, per-site replay settings (matching rules, clock freezing), dry run with sample crawl | Dry run lists matches and the deciding rule |
| 2b0 | S | `store`: streaming blob write (spool to disk while hashing, no whole body in memory); the recorder writes large bodies through it instead of holding a copy | Recording a body larger than memory limits keeps memory flat; crash tests still pass |
| 2b0b | S | `store` + `proxy`: streaming blob read; replay sends bodies from the store in pieces, with Range served by seeking (raw blobs) or decoding up to the range (zstd); the hash is checked while reading, and a mismatch ends the response with an error instead of completing it | Replaying a body larger than memory limits keeps memory flat; a Range on a large blob reads no more than it needs; a corrupt blob never ends as a complete response |
| 2b | M | `crawler` HTTP engine: queue in SQLite, depth/max pages, robots.txt, per-host rate limit, 429/503 back-off, resume after restart; fetches through the proxy | Crawl of a local test site is resumable and polite |
| 2c | M | `crawler` Chromium engine (optional, restricted process), scroll and network-idle, automatic engine selection, recording at device pixel ratio 2, per-site consent cookie or dismiss step | JS test site captured by Chromium, static one by HTTP; a fixture consent dialog is not in the capture |
| 2d | S | Scheduler: cron and adaptive intervals | Jobs run on time across restarts |
| 2d1 | S | Scheduler: a run missed while the server was down is skipped, not caught up (decision after 2d); a 5-minute grace | The missed run is skipped and in the history; a restart within the grace still runs it |
| 2e | M | `compare` steps 1 to 3 (conditional request, hash, text with ignored regions), noise suggestions | Fixture pairs give expected diffs |
| 2f | M | `compare` steps 4 and 5 (structure, visual with highlighted areas), whole-site comparison | Visual diff on fixed-size screenshots |
| 2g | S | Alerts: console, email, webhook, syslog, RSS | Each sink has an integration test |
| 2h | M | Quotas (80% warning, 95% cleanup), retention including thinning, pins, trash, cleanup order from the design | Cleanup preview equals what is actually removed |
| 2h1 | S | Pins and the trash also in the capture log (new record kinds, log version 2; a version-1 log is rewritten on open), so an index rebuild keeps them (decision after 2h) | A rebuilt index has the same pins and trash; crash at every step keeps them |
| 2h2 | M | The server runs the scheduler, crawls, change alerts and cleanup (daily and after crawls), with the paused scopes kept across restarts (decision during 1h) | Scheduled crawls run in a running server; a full quota pauses recording until a cleanup finds room |
| 2i | L | `console`: server tree, Disk space, Captures, Rules, Jobs, Changes, Devices, Audit log; paged lists; previews as images or plain text only | Works against a server with 1 million synthetic captures over a slow link |
| 2j | M | Full-text search (tantivy, PDF text) and dead-link rescue | Search finds PDF text; a removed site opens from the archive in fallback mode |
| 2k | S | Instant-save rolling buffer, bookmark import | Bookmark file from Chrome and Firefox imported |
| 2l | M | Extension (full): depth/site/selected links, watched pages with region picker, rule from URL, timeline with Compare, collections/tags/notes, DOM snapshot upload | Feature list from DESIGN.md is covered |
| 2m | S | WARC/WACZ import and export, checked against a second tool (for example py-wacz validate) | Round trip keeps every response |
| 2n | M | Release: installers per OS, signed binaries, setup wizard for the certificate, docs; phase 2 exit test automated | Stable 1.0 tagged |

### Phase 3: on the move

Exit test: an air-gap bundle verifies on an isolated machine.

| Step | Work |
| --- | --- |
| 3a | Travel pack: sync chosen collections to a laptop server |
| 3b | Air-gap bundles: signed exports with file list and hashes, offline verification command |
| 3c | Feed and sitemap watching |
| 3d | Highlights and notes tied to captures |
| 3e | Proof of capture: hash and RFC 3161 trusted timestamp |
| 3f | Prometheus metrics with growth forecast |
| 3g | Read-only MCP server for AI access |

### Phase 4: extensible

Exit test: a lost server is rebuilt from its copy.

| Step | Work |
| --- | --- |
| 4a | Replication to a second server, with integrity checks and repair |
| 4b | Media capture handed to yt-dlp |
| 4c | Sandboxed WebAssembly site scripts |

Phases 3 and 4 get detailed steps when phase 2 is close to done.

## 5. Questions to settle before or during phase 1

1. **Which device is browsing?** Modes are chosen per browser profile, but a
   proxy on localhost sees no identity. Proposal: each paired browser gets
   its own proxy credentials (`Proxy-Authorization`). The extension supplies
   them through `webRequest.onAuthRequired`, and the proxy uses them to pick
   the profile and its mode.
2. **Interception in archive modes.** In Archive first, Offline and Time
   travel, hosts with archived content must be intercepted even when no rule
   matches them now. Otherwise their pages pass through as a tunnel and
   cannot be replayed. Proposal: the interception set is the rule hosts plus
   the archived hosts, minus the never-intercept list.
3. **Admin authentication.** Proposal: mTLS with per-device client
   certificates from an admin CA that is separate from the interception CA.
   The alternative is signed bearer tokens.
4. **Extension language and build.** Proposal: TypeScript with one Manifest
   V3 codebase for Chrome and Firefox, licensed GPL-3.0-or-later.
5. **Minimum Rust version and platforms.** Proposal: the latest stable Rust
   minus two releases. Targets as in the design's platform table.
6. **Name.** Check crates.io, GitHub and trademark registers, as the design
   says, before the first release.
7. **hudsucker leak (from 0b).** Proposal: open an upstream issue and pull
   request for a hook to refuse unknown tunnelled protocols, and carry our
   own patch meanwhile (step 1e0). The alternative is a maintained fork.
   The agent has no GitHub token, so the upstream issue has to be opened by
   the maintainer; a draft is in the 0c pull request description.

## 6. Replay test corpus

The design asks for about 20 varied sites. The corpus is a fixed list kept
in `tests/corpus.toml`. It is run by hand and before each release. The
spike's list in `spike/corpus.json` is the starting point. Categories, with
two or three sites each:

- static documentation sites
- a news site with ads and consent banners
- a single-page app (React or Vue) with an API backend
- a site with infinite scroll
- a site served over HTTP/2 only
- pages with web fonts, `srcset` images and lazy loading
- a PDF-heavy vendor advisory page
- a page that uses WebSockets
- a page behind a login (a test account)
- a site with strong bot protection, expected to fail and use the snapshot
  fallback

Each run records a pass/fail per site, with screenshots, so that replay
quality can be followed between releases. Following the spike, each run
also replays on a second screen size at 2×, and with the browser clock
moved ahead, because those found problems that an immediate replay did not.

Not yet covered: a page behind a login (needs a test account), Firefox, and
service workers.

## 7. Development environment notes

- The VPS has Rust 1.100. Without sudo, Node 22 and Playwright's Chromium
  headless shell are installed under the user's home, with the missing
  system libraries unpacked from Ubuntu packages. Firefox is not installed
  yet.
- Network-cut tests use a Linux network namespace in CI. The VPS does not
  allow unprivileged namespaces, so there the spike's approach is used
  instead: the browser cannot resolve names and the proxy never forwards.
  On Windows and macOS the tests fall back to blocking at the proxy, which
  tests less.
- Console tests run under Xvfb on Linux.
