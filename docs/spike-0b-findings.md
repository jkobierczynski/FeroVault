# Replay spike: findings (step 0b)

The spike recorded 20 sites through an intercepting proxy, then opened each
one again with the network cut. It checks the riskiest part of the design
before anything is built on it: whether pages served from the archive at
their original URL actually work.

The spike code is in [`spike/`](../spike/README.md). It is throwaway code
and is not part of the workspace.

## Summary

- **Replay at the original URL works.** 19 of 20 sites replayed offline with
  the same text and pixel-identical screenshots, including single-page apps,
  map tiles, a PDF and pages with HTTP/2. The 20th, Medium, was already
  blocked by Cloudflare when recording. Nothing reached the internet from the
  browser.
- **Content is matched exactly.** 1,498 of 1,653 replayed HTTP requests matched
  on method, URL and body. Almost everything that needed a looser match, or
  missed, was analytics, telemetry or a CORS preflight.
- **Three problems need design changes:**
  - responsive images miss on a different screen
  - pages break when replayed later unless the clock is frozen, and freezing
    breaks a bot-protection challenge
  - hudsucker tunnels unknown protocols to the real host, even in offline
    mode

## How it was tested

| | |
| --- | --- |
| Proxy | hudsucker 0.25.0 (`http2`, `rcgen-ca`, `rustls-client`), hyper 1.13, rustls 0.23 |
| Browser | Chrome for Testing 161 headless shell, through Playwright 1.66, 1280×900, new profile per visit, service workers blocked |
| Record | Visit, wait for network idle, scroll 8 screens, back to top, screenshot and page text |
| Replay | Same visit with the proxy in replay mode, where it answers only from the store and never forwards. The browser cannot resolve host names (`--host-resolver-rules=MAP * ~NOTFOUND`), so the proxy is its only way out |
| Variants | **Now**: straight after recording. **+30 days**: browser clock moved 30 days ahead. **+30 days, frozen**: the same, with a script injected into HTML that freezes `Date` and `Math.random` at capture time. **HiDPI**: replay on a 1440×900 screen at 2× |
| Verdict | `pass` means text similarity ≥ 0.95 and pixel difference ≤ 5%. `partial` means text ≥ 0.8. `bot-wall` means the recorded page itself was a challenge or block page |

The VPS does not allow unprivileged network namespaces, so the network cut
relies on the browser's resolver rules plus a proxy that never forwards. In
CI, phase 1 can cut the network properly with a network namespace.

## Results

Verdicts below show (text similarity / pixel difference).

| Site | Category | Exchanges / size | Now | +30 days | +30 days, frozen | HiDPI misses |
| --- | --- | --- | --- | --- | --- | --- |
| rust-book | static docs | 25 / 0.3 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| python-docs | static docs | 19 / 0.0 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| mdn | static docs | 77 / 0.4 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 7 (telemetry) |
| wikipedia | static docs | 40 / 0.5 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 2 images |
| apod | images | 68 / 1.8 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| bbc | news, ads, consent | 166 / 2.1 MB | pass (1 / 0) | pass (0.952 / 0) | pass (1 / 0) | **28 images** |
| guardian | news, ads, consent | 124 / 2.1 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| nos | news, ads, consent | 217 / 6.2 MB | pass (1 / 0) | pass (0.997 / 0) | pass (1 / 0) | **73 images** |
| crates-io | SPA with API | 102 / 0.4 MB | pass (1 / 0.001) | pass (0.996 / 0.032) | pass (1 / 0.025) | 1 |
| github | SPA with API | 119 / 1.8 MB | pass (1 / 0) | pass (1 / 0.004) | pass (1 / 0) | 0 |
| osm | SPA, map tiles | 41 / 1.4 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 4 tiles |
| devto | infinite scroll | 118 / 3.7 MB | pass (1 / 0) | pass (0.982 / 0) | pass (1 / 0) | 0 |
| smashing | fonts, srcset, lazy images | 112 / 1.0 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| nvd | vendor advisory | 43 / 1.8 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| cisa | vendor advisory | 98 / 3.2 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 1 (analytics) |
| arxiv | PDF | 34 / 2.9 MB | pass (1 / 0) | partial (0.98 / 0.174) | pass (1 / 0) | 0 |
| hn | static, simple | 6 / 0.0 MB | pass (1 / 0) | pass (1 / 0) | pass (1 / 0) | 0 |
| blitzortung | WebSocket | 154 / 11.1 MB | pass (0.977 / 0) | pass (0.981 / 0) | pass (0.977 / 0) | 3 |
| stackoverflow | bot protection | 77 / 1.8 MB | pass (1 / 0) | pass (1 / 0) | **fail (0.021 / 0.086)** | 1 |
| medium | bot protection | 9 / 0.0 MB | bot-wall | bot-wall | bot-wall | 0 |

The arxiv PDF (2.2 MB) was fetched again offline and was byte-identical.

Matching tiers in the **Now** replay:

| Tier | Requests | What it matched |
| --- | --- | --- |
| exact (method, URL, body hash) | 1,498 | All page content |
| normalised (tracking parameters removed, query sorted) | 0 | Nothing |
| body ignored (POST matched on URL only) | 32 | Consent managers, Sentry, GitHub collector, Qualtrics, the Stack Overflow challenge |
| path only (query ignored) | 115 | Beacons: `a1.api.bbc.com` (55), `topspin.npo.nl` (20), `ophan.theguardian.com` (11), Google Analytics, Matomo, Siteimprove |
| miss | 8 | Telemetry POSTs with a fresh UUID in the path, CORS preflights never seen while recording |
| WebSocket blocked | 7 | blitzortung live feed |

## Findings

### 1. Exact matching is enough for content; beacons need their own answer

Every request that affected what was shown matched exactly. The looser tiers
were used almost only by analytics. Their URLs carry a client ID, a
sequence number or a random value (`idclient`, `cid`, `_p`, `rnd`, `sid`),
so they never repeat.

Answering a beacon with a stored response for a different beacon is
harmless, but it is not the goal. Offline, those requests should get an
empty answer:

- a `204 No Content` for unmatched POSTs and `navigator.sendBeacon` calls
  (`Sec-Fetch-Dest: empty`) to hosts with no stored response at that path
- a permissive CORS preflight answer for an unmatched `OPTIONS` request
- by default, no recording at all for hosts on a tracker list. This also
  saves space.

The tracking-parameter tier never fired, because every visit started from a
clean URL. It still belongs in the design for links that carry `utm_`
parameters, but it is low priority.

### 2. Responsive images miss on a different screen

Replaying on a 1440×900 screen at 2× made the browser choose other
`srcset` candidates:

- BBC: `…/news/800/…jpg.webp` instead of the recorded `…/news/320/…`
- NOS: `…-768x576.webp` instead of the recorded `…-384x288.webp`

Text was unaffected, but 28 BBC and 73 NOS images were blank. The design
replays in "a normal browser", which is rarely the same window as the one
that recorded. Two changes:

- **An image-variant tier.** When an image request misses, serve the
  recorded image from the same host whose URL differs only in numeric parts,
  choosing the closest size at or above the one requested.
- **Recording at 2×.** The crawler and the Chromium engine should record at
  a device scale factor of 2, so the larger variants are stored.

Map tiles (OSM, 4 misses) depend on the viewport and cannot be fixed this
way. Recording a margin around the viewport would help.

### 3. Replaying later breaks pages unless the clock is frozen

With the browser clock 30 days ahead:

- BBC threw React hydration errors (#418, #425), because "2 hrs ago"
  rendered by the server no longer matched what the client rendered. Text
  similarity dropped to 0.952.
- arxiv's visual difference rose to 17%, and dev.to's text similarity fell
  to 0.982.

Freezing `Date` and `Math.random` at capture time brought every one of
these back to 1.0.

However, freezing broke Stack Overflow. Its Cloudflare challenge script
failed (`atob` error) and the page dropped to 2% of its text. Without
freezing it replayed fine, because the challenge POST was answered from the
store. Freezing should therefore:

- be on by default in Offline and Time travel mode, with a per-site switch
- switch itself off on pages that load a known challenge script (for
  example `/cdn-cgi/challenge-platform/` or `challenges.cloudflare.com`)
- not remove the page's Content-Security-Policy. The spike removed it to
  run an inline script. FeroVault should add the script's hash to
  `script-src` instead.

### 4. hudsucker tunnels unknown protocols to the real host

hudsucker reads the first bytes after a `CONNECT`. If they are neither TLS
nor `GET `, it opens a TCP connection to the real host and copies bytes
both ways. It does the same when `should_intercept_tls` returns false. The
handler is not asked, so a proxy in replay mode still made the connection.
This was reproduced with a local listener, which received the client's
bytes.

The design requires that nothing reaches the internet in Offline and Time
travel mode. That needs a change in hudsucker:

- an upstream pull request adding a hook (or an option) to refuse a tunnel,
  or
- a patched copy until that is merged.

Refusing `CONNECT` in `handle_request` is not enough, because the protocol
is only known after the `CONNECT` has been accepted.

### 5. The recorder must stream, and Range requests need care

- The spike buffered every body in memory, with a 20-second limit. That did
  not fail here, but long polls, event streams and large downloads would.
  The real recorder must pass the body to the browser while it hashes and
  writes it.
- Blitzortung (11 responses) and the Guardian (1) used `206 Partial
  Content`. The spike replayed a stored 206 for any range. FeroVault should
  store the full resource where possible and answer Range requests from it.

### 6. Bot walls and consent dialogs end up in the archive

- Medium returned Cloudflare's "Attention Required" (403) to the headless
  browser. The spike stored and replayed it faithfully. Captures need a
  check for challenge and block pages, so they are marked failed instead of
  silently kept. The design's risk table already proposes the extension's
  page snapshot as the fallback.
- Stack Overflow first answered with a 403 challenge, which the page solved
  in JavaScript. A check on the HTTP status alone would have rejected a good
  capture.
- BBC, the Guardian and NOS were stored with their consent dialog showing,
  because every headless visit is a first visit. Browser captures do not
  have this problem. The crawler needs a stored consent cookie per site or a
  dismiss step.

### 7. WebSockets, HTTP/2 and size

- **WebSockets.** Offline, the 7 WebSocket attempts were refused, and the
  blitzortung map still showed with no live data. 34 messages were seen
  while recording. Replaying messages is not needed for phase 1.
- **HTTP/2.** It works between browser and proxy (ALPN `h2`, checked with
  curl) and upstream, with hudsucker's `http2` feature.
- **Size.** 20 page visits stored 1,649 exchanges and 42.5 MB of bodies,
  uncompressed and before deduplication: about 2 MB per page. The extremes
  were the blitzortung map (11 MB) and NOS (6.2 MB).

## Limitations

- **One browser.** Only Chromium was tested. Firefox may request different
  resources, for example other image formats.
- **Short gap.** Each replay ran minutes after recording. "+30 days" only
  moved the browser clock and did not test real ageing.
- **Corpus gaps.** There is no site behind a login, because that needs a
  test account. Service workers were blocked and are untested.
- **Single visits.** Each site was visited once, so pages that differ
  between visits were not measured.

## Proposed changes for step 0c

Step 0c built these into [DESIGN.md](DESIGN.md) and [PLAN.md](PLAN.md). Where the two differ, DESIGN.md is authoritative. In particular, the empty answers for beacons became the last matching tier rather than the second.

Each item names the plan step it affects.

1. **Matching order** (1f): exact, then the beacon answers from finding 1,
   then image variants (finding 2), then normalised, then per-site rules.
   Record which tier answered each response.
2. **Clock freezing** (1f): on by default offline, a per-site switch,
   automatically off on challenge pages, injected with a CSP hash.
3. **hudsucker leak** (1e): open an upstream pull request; carry a patch
   until it is released. Add a test that an unknown protocol after
   `CONNECT` never leaves the proxy in offline mode.
4. **Streaming recorder** (1e): tee bodies to the client and the store, and
   serve Range requests from full resources.
5. **Tracker list** (1e and 2a): never archive known analytics hosts by
   default.
6. **Capture quality** (1e and 2b): detect challenge and block pages and
   mark those captures failed.
7. **Crawler** (2c): record at 2×, and handle consent per site.
8. **Corpus** (section 6 of PLAN.md): replace lichess.org, which was behind
   a Cloudflare wall, with map.blitzortung.org for WebSockets. Add a login
   site once a test account exists.
