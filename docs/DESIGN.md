# FeroVault design document

Dec 30, 2026 · @Jurgen Kobierczynski

## Summary

FeroVault is a self-hosted web archive that works as a proxy. Pages you mark, or that match a rule, are stored on your server and replayed at their original URL, online or offline. FeroVault is a working name.

It has three parts: a headless Rust server, a browser extension, and a native Rust admin console that manages one or more servers remotely. All parts run on Windows, Linux and macOS. The project stands on its own and is licensed GPL-3.0-or-later.

Five decisions shape the design:

1. **One capture path.** Your browser and the crawler both go through the proxy, so everything is recorded, filtered and stored by the same code.
2. **Replay at the original URL.** The proxy answers for the real address, so stored pages need no link rewriting.
3. **Selective decryption.** Only hosts that match a rule are intercepted. All other HTTPS traffic passes through as an untouched tunnel.
4. **Content-addressed storage.** Each unique file is stored once, which makes disk use measurable and deletion exact. WARC and WACZ are the import and export formats.
5. **Admin outside the proxy.** The console uses its own port and connection, so a proxy fault never locks you out.

## Goals and non-goals

The first stable release has to do these things:

- Archive a page from the browser with one click, including pages behind a login.
- Archive automatically by wildcard and criteria, and crawl a site on a schedule.
- Compare any two captures, or a capture with the live page, on demand or on a timer.
- Browse the archive with no internet connection, in a normal browser.
- Show exactly what uses disk space, and enforce limits without surprises.
- Administer everything remotely from a native GUI, with a command-line tool for scripts.

It will not try to be:

- **A general caching proxy.** It stores what you choose to keep and is not meant to speed up browsing.
- **A security testing proxy.** It has no request tampering, fuzzing or scanning.
- **A way around access controls.** It keeps what your own session can already see, and does not defeat paywalls, DRM or CAPTCHAs.

## Architecture

The server is one Rust program that runs as a service and holds all data. The browser and the console can be on any machine that can reach it.

![Diagram: Everything from the web enters through one proxy (FeroVault components and connections)](images/chart-eb90cd6f7aeb8c60.png)

+ FeroVault server
  + Proxy (highlighted) · Applies the archive rules · Records and replays pages
  + Admin API · HTTPS and WebSocket on a separate port · Device pairing, roles and audit log
  + Scheduler and crawler · HTTP or headless Chromium · Fetches through the proxy
  + Comparison · Text, structure and visual · Sends change alerts
  + Storage · Blobs, capture manifests, SQLite index and full-text search · Quotas, retention and cleanup are enforced here
+ Browser and extension · Pages go through the proxy · Extension calls the admin API
+ Admin console · Native Rust GUI · Manages several servers
+ Command line · Same actions, for scripts · Local access for recovery
+ Internet · Reached only by the proxy
+ Browser and extension → Proxy
+ Browser and extension → Admin API
+ Admin console → Admin API
+ Command line → Admin API
+ Admin API → Scheduler and crawler
+ Admin API → Comparison
+ Scheduler and crawler → Proxy
+ Proxy ↔ Storage
+ Comparison ↔ Storage
+ Proxy ↔ Internet

The crawler has no connection of its own, so a scheduled crawl and a normal visit produce the same kind of capture. The console talks only to the admin API and keeps working when the proxy is stopped.

Headless Chromium runs as a separate, restricted process. It is optional, and a server without it can still archive static sites and pages you visit.

### Platforms and licence

| Part | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Server | Windows service | systemd service or container | launchd service |
| Console and command line | x86\_64 | x86\_64 and arm64 | Apple silicon and Intel |
| Certificate installation | Windows certificate store | System store and the browser’s own store | Keychain |

Firefox can keep its own certificate store on any system, so the setup wizard checks it separately. On Windows and macOS, Firefox also trusts the system store unless that is turned off. On Linux, Chrome and Firefox read only their own NSS stores, so the wizard installs the certificate there as well. On macOS, trusting the certificate always needs your approval in a dialog; the wizard checks afterwards that it is trusted, and an unattended install needs an MDM profile.

All code is licensed **GPL-3.0-or-later**, including the extension and the API client. Dependencies must have a GPL-compatible licence, and an automated check enforces this on every build.

FeroVault has its own proxy core, certificate handling and release schedule. It shares no crates with other projects.

## Capture and replay

### Proxy modes

Each browser profile picks a mode, and the extension can switch it per tab or per site.

| Mode | Page is in the archive | Page is not in the archive |
| --- | --- | --- |
| Live | Fetched live, recorded if a rule matches | Fetched live, recorded if a rule matches |
| Live with fallback | Live, or the archived copy if the site fails or returns 404 or 410 | Fetched live |
| Archive first | Served from the archive | Fetched live |
| Offline | Served from the archive | Shows a “not archived” page with a button to queue it |
| Time travel | Served as of the date you choose | Shows the nearest capture, if there is one |

Replayed pages must never be mistaken for live ones. The extension shows the capture date in its badge, and the proxy adds a response header with the capture ID.

### Making replay reliable

A throwaway prototype recorded 20 varied sites and replayed them with the network cut ([findings](spike-0b-findings.md)). Pages served at their original URL worked on 19 of them, and the rules below follow from what it measured.

**Matching.** Each request is answered by the first of these tiers that matches, and the response records which tier it was:

1. **Exact:** method, URL and a hash of the body. In the prototype this answered all page content.
2. **Normalised:** cache-busters and tracking parameters are ignored and the query is sorted. For POST and API calls, the body is normalised too before hashing.
3. **Per-site rules:** for sites that need more, for example removing a session parameter, or timestamps and request IDs from a JSON body. They are the `[rule.replay]` settings of the rule that archives the URL.
4. **Image variants:** a missing image is served from a recorded one on the same host whose URL differs only in numbers, picking the closest size at or above the one asked for. Without this, a screen with another size or pixel density asks for `srcset` variants that were never recorded.
5. **Empty answers:** offline, an unmatched POST, `sendBeacon` call or CORS preflight gets `204 No Content` or a permissive preflight answer. In the prototype these were nearly all analytics and telemetry, which carry a fresh ID on every call and never match. Serving them a stored answer to a different call would be wrong, and an error would only add noise.

Anything else gets the "not archived" page or a 404.

**Clock.** Pages replayed days later can break when they compare the server's rendered time with the browser clock. In the prototype, a React news site threw hydration errors this way, 30 days on. An injected script freezes `Date` and `Math.random` at the capture time:

- It is on by default in Offline and Time travel mode, with a switch per site.
- It turns itself off on pages that load a known bot challenge, because freezing the clock breaks those scripts.
- The script is allowed by adding its hash to the page's Content-Security-Policy. The policy is never removed.

**Range requests.** Media and fonts are often fetched in parts. The full resource is stored where possible, and Range requests are answered from it.

**Leaks.** In Offline and Time travel mode, nothing reaches the internet, including WebSockets and any protocol other than HTTP and TLS tunnelled through `CONNECT`. The proxy refuses these instead of passing them on.

**How the proxy does this.** These are the details chosen when replay was built:

- Every replayed response has three headers: `X-FeroVault-Capture` (the capture ID), `X-FeroVault-Captured-At` (RFC 3339) and `X-FeroVault-Tier` (`exact`, `normalised`, `site`, `image-variant`, `empty` or `miss`). Replayed responses are sent with `Cache-Control: no-store`, so the browser never keeps an archived copy as if it were live.
- Image variants are tried only for image requests (fetch metadata, `Accept`, or the file name). A candidate has the same URL with only numbers changed; the first number that differs is taken as the size. Without a candidate at or above the size asked for, the largest smaller one is used.
- An unmatched GET for a tracker host also gets `204`, so a page does not wait for it.
- The clock script is injected after `<head>`, before the page's own scripts, and only into HTML that decodes. The page is then served unencoded. The CSP hash is added to `script-src-elem`, else `script-src`, else a new `script-src` that copies `default-src`. A policy that allows `'unsafe-inline'` without a nonce or hash is left alone, because adding a hash would switch `'unsafe-inline'` off.
- `Date` starts at the capture time and runs at normal speed, so timers and animations work. `Math.random` gets a fixed seed from the capture time.
- A Range request for a stored full response is answered with `206` from that body, or `416` if it cannot be satisfied. Bodies are streamed from the store in pieces, so replaying a large file needs little memory. A whole body is checked against its hash on the way, and its last bytes are held back until the hash matches, so a damaged body ends with a broken connection, never as a complete response. A range is read by seeking (or decoding up to it, for a compressed file) and is checked for length only, because the hash needs every byte; `check` verifies whole blobs. Pages that get the clock script are read whole, up to 32 MB.
- Live with fallback asks the archive first and keeps the match. The archived copy is served when the site returns 404 or 410, or cannot be reached.
- Time travel serves the newest capture at or before the chosen date. Before the first capture, it serves the oldest one.
- The replay index lives in memory. It is built from the store's manifests when the proxy starts, and each new capture is added once it is written.

### Browser extension

The extension is a remote control and does not do the archiving itself. Chrome’s Manifest V3 limits blocking request handlers to [policy-installed extensions](https://developer.chrome.com/docs/extensions/reference/api/webRequest), so interception belongs in the proxy.

It offers:

- Archive this page, this page and its links to depth N, this whole site, or the selected links.
- Mark a page as **watched**, with an interval and an optional region picked by clicking on the page.
- Create a rule from the current URL, with a preview of what it would match.
- A timeline of earlier captures, with Compare next to each one.
- Collection, tags and a note at the moment of saving.

The recorder streams each response to the browser while it keeps a copy, so long downloads, long polls and event streams are never delayed. The copy is held in memory up to 1 MB. A longer body is written to a spool file in the store while it streams, and hashed on the way, so memory stays flat whatever the size. Each piece still reaches the browser at once; only a disk slower than the network makes the next piece wait. Bodies above a size limit (4 GB by default) reach the browser in full and are recorded without the body. Request bodies stay in memory (4 MB limit), because password fields must be removed from the whole body before it is stored.

The proxy groups exchanges into page captures: a page load opens a capture, and requests whose `Referer` is that page, or a file already in it, join it. A capture is written once the page has been quiet for a while (10 seconds by default).

When you mark a page whose host was not being intercepted, the extension adds the host and reloads the page past the browser cache. Without that reload, cached files would never pass through the proxy.

For pages that change after loading, the extension can also upload a snapshot of the page as displayed. It is stored next to the network capture, never instead of it.

### Crawler

The crawler has two engines behind one queue:

- **HTTP engine** for static sites. It is fast and light on memory.
- **Chromium engine** for JavaScript sites. It drives headless Chromium through the proxy, scrolls the page and waits for network idle.

Rules choose the engine. In automatic mode the HTTP engine runs first, and a page with little text but many scripts is retried in Chromium. The crawler obeys robots.txt by default, limits requests per host, backs off on 429 and 503, and resumes after a restart.

How the HTTP engine crawls a rule:

- It starts at `crawl.start` (or the rule's include patterns that are plain URLs) and follows links the same rule archives, breadth first, up to `depth` (default 2). It stops adding pages at `max_pages` (default 1000).
- For each page it also fetches the style sheets, scripts, icons and images the page names, if any rule archives them. For an image with `srcset` it takes `src` and the largest candidate. It sends them with the page as `Referer` and the right `Sec-Fetch-Dest`, so the proxy stores them in the page's capture. Files that style sheets load (`url(...)`) come with the Chromium engine.
- It honours `<meta name="robots" content="nofollow">` and `rel="nofollow"` links.
- robots.txt follows RFC 9309, for the product token `FeroVault`, including `crawl-delay` (capped at 60 seconds). A robots.txt that answers 4xx allows everything. One that cannot be read (5xx, 429, no connection) is asked again with back-off; after five failures the host is not crawled. `robots = false` in `[rule.crawl]` turns this off.
- It sends one request at a time, and to each host no more often than `rate` allows (default `1/s`).
- On 429 or 503 the host waits for `Retry-After` (at most an hour), or 1, 2, 4 ... up to 512 seconds. The URL is tried at most five times.
- The queue is a SQLite file. A job stopped or killed mid-way continues where it was; only the request in flight at the time is repeated.

The crawler proves it is the crawler with a token the proxy makes at every start, in an `X-FeroVault-Crawler` header that the proxy removes. With the token the proxy does not record the crawler's 429 and 503 answers, because the crawler asks again. It also skips recording requests marked `no-record`: robots.txt, and the sample pages of a dry run. A wrong token changes nothing. A page marked through the admin API is fetched with `<token> mark`, on the `CONNECT` as well: the proxy then decrypts that connection and records the page and the files its HTML names (styles, scripts, images, frames) as one capture, even when no rule covers them and on any host. Only these connections are decrypted for a mark; the browser's own traffic to those hosts is not. Never-intercept and tracker hosts and the never-archive list still win. A marked capture has no rule, so the server's quota and retention apply to it, and no criteria are checked: it was asked for by name. For https the crawler trusts only the interception CA, so a host the proxy does not intercept fails instead of being fetched around the archive.

The Chromium engine records at a device pixel ratio of 2, so that the larger image variants are stored as well. Every crawl is a first visit, so each site can store a consent cookie or a step that dismisses its consent dialog. Without one, the archived pages show that dialog.

How the Chromium engine works:

- Chromium is optional. The crawler is given its path (`Crawler::with_chromium`); without it, `engine = "auto"` stays on HTTP and `engine = "chromium"` pages fail with a note.
- In automatic mode a page counts as needing scripts when it has under 256 characters of visible text and at least one script. It is then loaded again in Chromium right after the HTTP fetch. Both loads land in the same capture, and the rendered load is its page. Pages with text stay on HTTP.
- A page is loaded in a new tab at 1280 x 800 CSS pixels and a device pixel ratio of 2. The engine waits for the load event and then for the network to be idle (no request for 0.5 seconds; event streams do not count). It then scrolls to the end in steps, waiting for idle after each, so lazy content is loaded and recorded. A page may take 45 seconds at most.
- Links are read from the rendered page, so links that only scripts make are crawled too. Chromium fetches the page's files itself; the HTTP engine's file list is not used.
- `consent_cookie = "name=value"` in `[rule.crawl]` is sent with every page, by both engines. `consent_click = "<selector>"` is clicked after the load in Chromium; the page is then loaded again, and that second load is the capture's page. This works for sites that remember the choice in a cookie.
- Chromium runs restricted. It gets a fresh profile in a temporary folder, removed afterwards. All its traffic goes to the proxy, loopback included. Its own name lookups all fail and WebRTC may not send UDP around the proxy, so the proxy is its only way out. Background services (updates, sync, translation, metrics) are off. It trusts the proxy's certificates by their key, and checks all others as usual. Chromium's own sandbox stays on, except where the system blocks it (Linux CI runners and this project's test server need `sandbox = false`).
- It sends the crawler token with every request, so its 429 and 503 answers are treated like the HTTP engine's.

The proxy engine can build on [hudsucker](https://docs.rs/crate/hudsucker/latest), a Rust interception proxy with HTTP/2 and WebSocket support, licensed MIT or Apache-2.0. In version 0.25, a connection that is neither HTTP nor TLS after `CONNECT` is tunnelled to the real host without asking the handler. The same happens for hosts the proxy does not intercept. That breaks the offline guarantee, so FeroVault carries a patch (`vendor/hudsucker`) until the upstream project has a hook: `should_tunnel` is asked before any tunnel is opened and can refuse it. The patch also adds a `websocket-tls` feature: without it, hudsucker 0.25 ignores the TLS settings it is given for WebSocket connections to the site, unless its `rustls-client` feature (with its own root list) is on.

### Capture quality

A capture can look complete and still be useless. Before a capture is kept:

- **Challenge and block pages** from bot protection ("Just a moment", "Attention Required", "Access denied") are detected by the final page, and the capture is marked failed. The HTTP status alone is not enough: some sites answer 403 first and let the page solve a challenge.
- **Failed captures** are listed in the console with the reason, and cleanup removes them first.
- **The extension's page snapshot** is the fallback for sites that block the proxy or crawler.

## Archive rules

A rule says which URLs it covers, which responses to keep, how to crawl, and how long to keep the result. The console, the extension and the command line all edit the same rules.

```toml
[[rule]]
name       = "Vendor advisories"
collection = "security"
include    = ["https://*.example.com/advisories/**"]
exclude    = ["**/login*", "**?*sort=*"]

[rule.criteria]
content_type = ["text/html", "application/pdf", "image/*"]
max_size     = "50MB"
status       = [200]
language     = ["en", "nl"]
text_any     = ["CVE-", "firmware"]

[rule.crawl]
engine    = "auto"
depth     = 3
max_pages = 2000
rate      = "1/s"
schedule  = "0 3 * * *"

[rule.compare]
ignore   = [".cookie-banner", "time", "#related"]
alert_at = "5%"

[rule.retain]
keep  = "changed-only"
quota = "10GB"
```

**Wildcards.** `*` matches within one part of a host or path, `**` matches across parts, and `re:` starts a regular expression. Matching runs on a normalised URL. A pattern without a scheme matches http and https, a pattern without a path covers the whole site, and a pattern without a query ignores the query. A pattern can start with `**` to match any host, as in the exclude list above. The full syntax is in the `urlnorm` crate.

**Criteria.** Content type, size, HTTP status, language, link depth, last-modified date, words in the text, and presence of a CSS selector. Language, text and selector criteria apply to pages only. When a page is kept, the images, styles and scripts it needs are kept with it; only the size limit applies to them. A file above `max_size` is kept without its body, with a note. A page that fails a criterion is not written, and neither are its files. Something unknown, such as a missing language tag or `Last-Modified` header, passes: keeping too much is better than losing a page.

**Trackers.** Known analytics and advertising hosts are never archived by default. They take space, and offline they only need the empty answer described under replay.

**Precedence.** The global never-archive list always wins. After that the rules are asked from the top, and the first rule whose include matches decides. If that rule's exclude also matches, the URL is not archived and lower rules are not asked: an exclude beats an include.

**Dry run.** Every rule can be tested before it is saved. The result lists matching URLs already seen, the rule that decided each one, and an estimated size based on a small sample crawl. The sample starts at the rule's `crawl.start` URLs, follows links the rule would archive up to its depth, and multiplies the bytes kept per page by `max_pages`. `ferovault rules dry-run` runs it against a store. The sample pages are fetched through the proxy, marked so that they are not archived, with robots.txt and the rate obeyed; the command line gets the sample once it can reach a running server.

**Rule file.** Besides `[[rule]]`, a file has `never_archive`, a server `quota`, `[[alert]]` entries, `console_url`, and `[[collection]]` entries with their own `quota` and `retain`. Unknown keys are refused, so a typo is an error, and all problems are listed at once. Sizes use KB, MB and GB (powers of 1000) or KiB, MiB and GiB (powers of 1024). Retention is `keep = "all"`, `"changed-only"`, `"last"` (with `last = N`) or `"thinning"` (with steps, or the default above). `[rule.crawl]` also has `robots` (default true), `private_network` (default false), `consent_cookie`, `consent_click`, `screenshots` (default false; needs `engine = "chromium"`), and `interval_min` and `interval_max` for `schedule = "adaptive"`. `[rule.compare]` has `ignore`, `alert_at`, `conditional` (default true), `structure` and `visual` (both default false). `[[alert]]` and `console_url` are described under Alerts. The `crawl`, `compare` and `retain` settings are checked when the file is loaded and used by their own steps.

## Comparison

Comparison runs from cheap to expensive and stops as soon as the answer is “no change”.

1. **Conditional request.** If the server confirms the page is unchanged through its ETag or Last-Modified header, nothing is downloaded.
2. **Hash.** The stored content hash is compared with the new one.
3. **Text.** Readable text is extracted, ignored regions are removed, and the rest is compared word by word.
4. **Structure.** Links, headings, forms, scripts and response headers that were added or removed.
5. **Visual.** Two screenshots at the same window size, with changed areas highlighted.

Steps 4 and 5 run when you open a comparison or when a rule asks for them.

How steps 1 to 3 work in a crawl:

- For each page the crawler keeps what the last run of the rule saw: the body hash, `ETag` and `Last-Modified`, the readable text and the links.
- **Step 1.** The next run sends `If-None-Match` and `If-Modified-Since`. A 304 answer is not downloaded and not archived again, and the page's links from last time are followed. `conditional = false` in `[rule.compare]` turns this off, so every run downloads and archives the page.
- **Step 2.** The SHA-256 of the body. For pages loaded in Chromium it is the rendered page, not the empty shell the server sent.
- **Step 3.** The readable text is the words of the page without scripts, styles, the head and the `ignore` selectors. Each word belongs to a region: the nearest element with an id (`#stock`), else with a class (`div.ad`), else a `time` element. The texts are compared word by word. A change is the share of words removed and added among all words of both versions, and it is significant at `alert_at` or above. Files that are not HTML count as changed when their hash differs.
- Each change is recorded with its difference, for example `- Sold out` and `+ In stock` in region `#stock`.
- **Noise.** When the same region changes in three checks in a row, FeroVault suggests ignoring it. An unchanged check resets the count.

How steps 4 and 5 work:

- They run for a page whose text changed (the steps stop at "no change"), when the rule asks with `structure = true` or `visual = true` in `[rule.compare]`, and always when you open a comparison.
- **Step 4.** The structure of a page is its links (absolute, without fragment), headings with their level, forms (method, action and field names), scripts (their URL, or a hash of inline code) and response headers. Headers that change on every answer, such as `Date`, `ETag` and `Set-Cookie`, are left out. Headers are only compared when both versions have them; a page loaded in Chromium has none. The result lists what was added and removed.
- **Step 5.** `visual = true` needs `engine = "chromium"`. After the page is loaded and scrolled, it is scrolled back to the top, animations, transitions and the text cursor are switched off, and the whole page is taken as a PNG. The picture is 1280 pixels wide, one pixel per CSS pixel, and as high as the page, up to 8000 pixels. The last screenshot of each page is kept with the crawler's state, not in the archive. With `screenshots = true` in `[rule.crawl]` (default false) each capture also gets its screenshot as a `screenshot` attachment, so any two captures can be compared visually later. That costs up to a few MB per page and run. The crawler hands the picture to the proxy while the page's capture is still open; only a request with the crawler's token can do that, and it never leaves the proxy.
- Two screenshots are cut into cells of 8 by 8 pixels. A cell changed when a pixel in it differs by more than 32 in a colour channel. Touching cells form an area, and areas 2 cells apart or closer are joined into one box. When one picture is taller, the extra part counts as changed. The change is recorded with its boxes and a copy of the new screenshot with the boxes tinted and outlined in red.
- **Whole sites.** A version of a site is the latest good capture of each page under a URL prefix taken in a period, such as one crawl run. Two versions give the pages added, removed and changed (steps 2 and 3 per page). Failed captures, such as challenge pages, are no version of a page.
- The command line has `ferovault compare captures`, `compare site` and `compare images`. The console and the extension come with their own steps.

**On demand.** Pick any two captures, or a capture and the live page, from the extension, the console or the command line. Whole sites can be compared too, giving a list of pages added, removed and changed.

**On a timer.** Each watched page or rule has a fixed schedule or an adaptive one. An adaptive schedule checks more often when a page changes often, and less often when it does not, between limits you set.

How the scheduler works:

- A rule with `schedule` in `[rule.crawl]` is run by the scheduler. A cron schedule (`"0 3 * * *"`, `"@daily"`) runs in the server's time zone. A time skipped when the clock goes forward runs at the same clock time after the change; a time that happens twice when the clock goes back runs once.
- `schedule = "adaptive"` runs again after an interval that halves when a run found changes and doubles when it found none, between `interval_min` (default 1 hour) and `interval_max` (default 7 days). A new adaptive rule runs at once, at the shortest interval. A run counts as changed when any page is new or changed by the comparison steps below, and as unchanged when every compared page is unchanged.
- When each rule runs next is kept in a SQLite file. After a restart, a run whose time passed while the server was down is skipped, and the rule waits for its next time: the next cron time, or one interval after the start for an adaptive schedule. The skipped run is in the history. A run missed by at most 5 minutes still runs, so a restart at the scheduled minute does not lose it. A run that was going when the server stopped runs again at once, and its crawl job continues where it was.
- Runs happen one at a time. The next time is counted from the end of a run, so a run that takes longer than its period does not pile up.
- Changing a rule's schedule starts it afresh; removing it removes its state.

**Noise control.** Most false alarms come from dates, ads, counters and session tokens. Regions can be ignored by selector or by clicking on them. When the same region changes in several checks in a row, FeroVault suggests ignoring it.

**Alerts.** A change above the threshold can go to the console, email, a webhook, syslog or an RSS feed. An alert contains the text difference and a link to the comparison.

Each place is an `[[alert]]` in the rule file, with one sink table:

```toml
console_url = "https://ferovault.lan:8443"

[[alert]]
name  = "advisories by mail"
rules = ["Vendor advisories"]   # default: every rule
[alert.email]
smtp         = "smtp.example.com:587"
user         = "ferovault"
password_env = "FEROVAULT_SMTP_PASSWORD"
from         = "FeroVault <ferovault@example.com>"
to           = ["me@example.com"]

[[alert]]
name = "console"
[alert.console]

[[alert]]
name = "chat"
[alert.webhook]
url        = "https://hooks.example.com/ferovault"
secret_env = "FEROVAULT_HOOK_SECRET"

[[alert]]
name = "log server"
[alert.syslog]
address  = "udp://logs.example.com:514"
facility = "local3"

[[alert]]
name = "feed"
[alert.rss]
file  = "/var/lib/ferovault/changes.xml"
items = 50
```

- **Which changes.** A change goes to an alert when it is at or above its rule's `alert_at`, and the alert lists the rule in `rules` or has no `rules`. Without `alert_at` a rule sends no alerts.
- **Link.** With `console_url`, the link is `<console_url>/changes/<id>`, the comparison in the console. Without it, alerts have no link.
- **Secrets.** Passwords and webhook secrets are not written in the rule file, which the console and the extension edit. `password_env` and `secret_env` name the environment variable that holds them.
- **Console.** The alert is kept for the console's list of changes, and logged as a warning.
- **Email.** `tls` is `"starttls"` (the default; the upgrade is required), `"tls"` (port 465) or `"none"`. A password is never sent with `"none"`. `ca` adds a private CA's certificate; otherwise the system's CAs are trusted. The mail is plain text in UTF-8.
- **Webhook.** A JSON POST with `id`, `rule`, `url`, `at`, `ratio`, `title`, `diff`, `structure`, `visual` and `link`. With `secret_env`, `X-FeroVault-Signature: sha256=<hex>` holds the HMAC-SHA256 of the body. Any 2xx answer counts as delivered. `ca` works as for email.
- **Syslog.** `udp://host:port` and `tcp://host:port` get RFC 5424 messages (octet counting on TCP), `unix:/path` the local form that `syslog(3)` writes (default `unix:/dev/log`). Severity is notice, the default facility is `daemon`. A message is one line of at most 2048 bytes: the title, the link and the difference.
- **RSS.** The file is rewritten with the latest `items` alerts (default 50), newest first, and replaced in one step so a reader never sees half a feed. Serve it with any web server or open it in a feed reader.
- **Delivery.** Alerts go out at the end of each crawl run. Each change is sent once per alert. A failed send is tried again at the next run, up to 5 times, and the log says when it is given up. An alert added later starts with the changes found after it.

## Storage and disk space

### Layout

- **Blobs.** Response bodies, named by their BLAKE3 hash and compressed with zstd where that helps. Small files are packed together to avoid millions of tiny files. A large body is spooled to a temporary file while it arrives, then renamed into place, or compressed into place if a 1 MB sample shows zstd saves at least 10%.
- **Manifests.** One record per capture: URLs, headers, times, rule, and the hashes it needs. Manifests are stored as blobs too, so the index can be rebuilt from them.
- **Capture log.** An append-only file lists every capture added and deleted, and every pin and trash change. Manifests alone cannot say which captures are live, because a deleted capture's manifest can stay in a pack file until compaction. A rebuild replays the log, then reads the manifests.
- **Index.** SQLite for URLs, captures, rules and jobs, plus a full-text search index.

WARC is the standard archive format, but deleting one page from a WARC file means rewriting the file. Because space management is a core requirement, WARC and its packaged form WACZ are used for import and export only. For export, [Wacksy](https://blogs.bodleian.ox.ac.uk/archivesandmanuscripts/2025/12/17/introducing-wacksy-a-library-for-writing-wacz-collections/) writes WACZ from Rust. Its authors call it experimental, so exports need checking against a second tool.

### Honest size figures

Because files are shared between captures, each item shows two numbers:

- **Total size:** everything the item needs.
- **Freed if deleted:** only the data that nothing else uses.

The console always shows the second number before you delete.

### Limits

| Control | Scope | What it does |
| --- | --- | --- |
| Free-space reserve | Volume | Stops all recording before the disk is full |
| Quota | Server, collection or rule | Warns at 80%, starts cleanup at 95% |
| Retention | Collection or rule | Keep all, last N, changed only, or thinning over time |
| File limit | Rule | Skips files above a size or of a type |
| Pin | Page or capture | Never removed automatically |

Thinning keeps, for example, every capture for 7 days, one a day for a month, then one a month.

**Free-space reserve.** The server config's `[store] reserve` is a size (`"20GB"`), a share of the data folder's volume (`"5%"`, the default) or `"off"`. The store refuses a new blob or capture when writing it would leave less free space than that, counting what is available to an ordinary user. It also refuses a long body that is being streamed to disk, as soon as the next piece would cross the line. The proxy then passes pages on without recording them, so browsing goes on. The server log says when recording stops and when it starts again. Reading, replay, deleting, cleanup and gc go on; gc is what makes room. Recording starts again by itself once the volume has the reserve plus a twentieth of it free, so it does not flap at the edge. The status shows free space, the reserve and whether recording runs. The store looks at the volume at most once a second, counting its own writes in between, so another program filling the volume is seen within a second. Sending this as an alert through the rule file's sinks comes with the server's alert dispatch (PLAN 2h2).

### Cleanup

Cleanup removes failed captures first, then unchanged duplicates, then captures past their retention, then the least recently viewed. The first and latest capture of a page are kept until everything else is gone. If only those and pinned items remain, recording pauses and an alert is sent.

Manual deletions go to a trash area for 7 days by default. Trash counts towards the quota and can be emptied at once.

How a cleanup run works:

- **Preview first.** A cleanup is worked out as a plan: each capture that goes, why, for which quota, and the bytes it frees. Applying the plan removes exactly those captures, in that order. `ferovault cleanup preview` shows the plan; `ferovault cleanup apply` carries it out and then reclaims the space.
- **Order.** First the trash older than 7 days. Then retention, on every run. Then each quota at 95% or more is cleaned until it is below 80%. Rules go first, then collections, then the server.
- **Quota order.** The trash first, then failed captures, then unchanged duplicates, then the least recently viewed. An unchanged duplicate has the same page document as the capture before it. A capture never viewed counts as viewed when it was taken. Whether a quota is cleaned depends on its use before the run. A quota at 95% is cleaned to below 80%, even when cleaning a narrower quota already brought it down some.
- **Never removed for a quota.** Pinned captures, captures of pinned pages, and each page's first and latest capture. Retention follows its setting exactly, but never removes a pinned capture.
- **Retention.** The rule's `[rule.retain]` decides, unless its `keep` is `"all"` (the default); then the collection's `retain` decides. `changed-only` keeps a capture whose page document differs from the one before. `thinning` keeps the oldest capture of each period (the periods are fixed in time), so a kept capture stays kept as it ages.
- **Space.** A quota counts the stored bytes of every blob its captures need, each blob once, including the trash. A removal frees the blobs no other capture needs.
- **Full.** A quota still at 95% after a run is full: only pinned, first and latest captures are left. Its recording pauses until a later run finds room. The recorder then refuses new captures in that rule, collection or the whole server.
- **Trash and replay.** Replay does not use a capture in the trash, or one that was deleted. Opening a page from the archive notes the view.
- **Where the marks live.** Pins and the trash are kept in the index and in the capture log, so an index rebuild keeps them. A page pin is logged as a hash of its URL, so a rebuild can restore it only while a capture of the page is left. The last views are kept in the index only; a rebuild forgets them, and cleanup then goes by capture time.

## Native admin console

The console is a native Rust desktop program built with egui, with no embedded browser. One codebase gives the same interface on Windows, Linux and macOS. It has a menu bar, a tree of servers on the left and one working area. The names and figures below are examples.

![Diagram: The disk space screen shows what each deletion would free (Disk space screen, wireframe with example data)](images/chart-3702f646bf2a5c96.png)

*The text below describes the image above and may be incomplete or inexact.*

+ FeroVault Console
+ File Server Archive View Help
+ home-server
+ Disk space
+ Captures
+ Rules · Archive by data freed if deleted
+ Jobs
+ Changes
+ Devices
+ Audit log
+ vps-1
+ Volume, 500 GB · Archive 152 GB · Other files 120 GB · Free 178 GB · Reserve 50 GB
+ Vendor docs · 61 GB
+ Security · 38 GB
+ Astronomy · 29 GB
+ Shared · 15 GB
+ News · 9 GB
+ Collection · Total size · Freed if deleted · Quota · Retention
+ Vendor docs · 76 GB · 61 GB · 100 GB · Keep all
+ Security · 42 GB · 38 GB · 60 GB · Changed only
+ Astronomy · 31 GB · 29 GB · 40 GB · Thinning
+ News (90% of quota) · 18 GB · 9 GB · 20 GB · Last 5 🟡
+ Preview cleanup
+ Set quota
+ Delete
+ Connected to home-server. Recording. 3 jobs running.

| Screen | What you do there |
| --- | --- |
| Disk space | See usage by collection, site, type or age. Set quotas, preview a cleanup, delete |
| Captures | Search, filter, tag, pin, export and open in the browser |
| Rules | Edit, reorder and dry-run rules |
| Jobs | Watch, pause, retry and reschedule crawls and checks |
| Changes | Review detected changes and compare captures side by side |
| Devices | Pair or revoke browsers and consoles, assign roles |
| Audit log | See who changed what, and when |

Preview cleanup lists every capture that would go and the space it frees, before anything is removed. Long lists load in pages from the server, so an archive with millions of captures stays responsive over a slow link.

The interface is separate from the API client, which is its own crate shared with the command-line tool.

## Remote administration and security

An intercepting proxy that stores browsing data is a high-value target, so the defaults are strict.

### Remote access

- **Separate ports.** Proxy and admin API listen separately. Both bind to localhost until you change them.
- **One API.** The console, extension and command line all use the same versioned HTTPS API, with a WebSocket for live events.
- **Pairing.** A new console or browser is approved with a one-time code and then uses its own key. Each device can be revoked separately.
- **Roles.** Viewer, archiver and administrator. The extension gets archiver rights and cannot delete or change limits.
- **Audit log.** Every administrative action, with device and time.
- **Recovery.** Local command-line access on the server always works, even if every paired device is lost.

For a server on the public internet, reach both ports through WireGuard or another VPN. The proxy refuses to listen on a public address without authentication, because an open proxy is found and abused quickly.

The admin API has two doors.

- **Local door.** Plain HTTP on a loopback address (`[api] listen`). Every request needs the local admin token: a random secret in the file `admin.token` in the data folder. Whoever can read the data folder (the service account, root, an administrator) is an administrator here. A web page is not: the door refuses requests with an `Origin` header and requests whose `Host` is not its own loopback address, which stops DNS rebinding. This is the recovery path.
- **Remote door.** HTTPS on a loopback or private address (`[api] remote`; off when absent), for paired devices. Its certificate comes from a second CA, the admin CA (`<data>/admin/ca/`, its secret `admin-ca.secret` next to the CA secret). The admin CA signs nothing else but device certificates; no browser trusts it.

**How pairing works.**

1. An administrator asks for a code (console, CLI, or the local door). The code is 8 digits, works for 10 minutes and once. A new code replaces one not yet used.
2. The device connects to the remote door. It does not trust the certificate yet, so it notes its SHA-256.
3. Device and server run SPAKE2 on the code. The code never crosses the network, and someone listening learns nothing to test guesses against.
4. The device confirms with a MAC over the certificate it saw and its request. A machine in the middle that ends TLS itself shows another certificate, so the server refuses. Three wrong confirmations end the code: an attacker gets three guesses out of 100 million.
5. The server answers with the device's credential, the admin CA certificate and its own MAC, which the device checks before it trusts any of it.

A console or the CLI sends a certificate request and gets a client certificate; its key never leaves the device. A browser cannot show a client certificate without asking the user to pick one, so the extension gets a device token instead. The token works only with the `Origin` of the extension that paired (`chrome-extension://…`, `moz-extension://…`); a web page cannot pair as a token device. The server keeps only SHA-256 hashes of certificates and tokens, in `devices.json`.

**Roles.** A viewer reads the status and captures. An archiver may also mark pages and set the mode. An administrator may do everything else: delete, start and stop the proxy, pair and revoke devices, read the audit log. A path not in the role table needs an administrator.

**Revocation.** Revoking a device takes effect at its next request, also on a connection already open: the device is looked up on every request.

**Audit log.** `audit.jsonl` in the data folder: every request that changes something, every refusal, and every pairing, with the device, the time and the answer's status. It is flushed to disk before the answer goes out.

**Command line.** `ferovault` uses the same API. After `ferovault pair SERVER CODE` it keeps the device's profile (server, admin CA, certificate and key) in the user's config folder and talks to the remote door. On the server's own machine, `--local` uses the local door with the admin token instead. `ferovault local …` works without the API, on the data folder, while the server is stopped: list and revoke devices, read the audit log, and make a new admin token. It opens the store first, so it refuses while the server runs.


### Server config and service

The server reads one TOML config file. Its checks refuse a local door (`api.listen`) that is not loopback, a remote door (`api.remote`) or proxy address that is not loopback or private (RFC 1918, shared, link-local, IPv6 unique-local; `0.0.0.0` means every interface and is refused), and a CA secret inside the data folder.

```toml
data_dir = "/var/lib/ferovault"
ca_secret = "/var/lib/ferovault-secret/ca.secret"
rules = "/etc/ferovault/rules.toml"
never_intercept = ["bank.example", "*.health.example"]

[proxy]
listen = "127.0.0.1:8080"
start = true
mode = "live"

[api]
listen = "127.0.0.1:8737"
remote = "192.168.1.10:8738"

[store]
reserve = "5%"
```

`ferovault-server service install` writes a default config if there is none, registers the service and starts it. `service uninstall`, `start`, `stop` and `status` do the rest; uninstalling keeps the config and the data.

| System | Service | Runs as | Config and data |
| --- | --- | --- | --- |
| Linux | systemd unit `ferovault` | A dynamic user made for the service; the rest of the system is read only, home folders and `/tmp` are hidden | `/etc/ferovault/ferovault.toml`; data in `/var/lib/ferovault`, the CA secret in `/var/lib/ferovault-secret` (both state directories, mode 0700) |
| macOS | Launch daemon `org.ferovault.server` | root | `/Library/Application Support/FeroVault/`, with `data` and `secret` |
| Windows | Service `FeroVault`, automatic start | LocalSystem | `C:\ProgramData\FeroVault\`, with `data` and `secret` limited to SYSTEM and Administrators |

With `--user`, Linux and macOS run the server as a user service (a systemd user unit, a launch agent) with the config and data in the user's folders.

The proxy can be stopped and started through the API while the API stays up. If the proxy's port is taken at start, the server logs it and keeps the API up. A mode set through the API lasts until the server stops; the config's `mode` applies at the next start.

### Interception

- The certificate authority is generated on the server at installation, and its private key never leaves that server.
- The key is stored encrypted (PKCS#8). The secret that decrypts it is a separate file outside the data folder, so a backup or export of the data folder holds no usable key. Replacing the authority makes a new key and a new secret.
- Leaf certificates are issued per host, valid for 30 days, and kept in memory only.
- Hosts that match no rule are not decrypted.
- A never-intercept list always wins. It ships with suggested categories such as banking, health and identity providers.
- The proxy checks upstream certificates strictly. A certificate error is shown to you and never hidden behind the proxy’s own certificate.
- A setup wizard installs the certificate, and the uninstaller removes it.

### Stored data

- Cookies, authorization headers and password fields are removed before storage.
- Crawling behind a login uses a separate, encrypted session per site. It is never written to an export.
- Pages captured while logged in are marked private and left out of exports and sharing unless you include them.
- Blobs and index can be encrypted at rest, with the key kept outside the data folder.
- Archived pages are untrusted. Previews in the console are images or plain text, never live HTML.
- The crawler refuses private network addresses unless a rule allows them (`private_network = true` in `[rule.crawl]`), so a hostile page cannot use it to reach your internal systems. This covers loopback, RFC 1918, shared, link-local, unique-local and multicast addresses, and host names that resolve to them. The proxy resolves the name again when it connects, so a host that changes its DNS answer in between is not caught yet; the proxy will check crawler requests itself later.

## Additional features

The first four add the most for the least work, because the core design already holds the data they need.

| Feature | What it gives you | Phase |
| --- | --- | --- |
| Full-text search | Find any page you saved by its content, including text in PDFs | 2 |
| Dead-link rescue | A page that has disappeared opens from the archive automatically | 2 |
| Instant save | A short rolling buffer of intercepted pages, so you can keep one after you have seen it | 2 |
| Bookmark import | Archive all existing bookmarks and report which are already dead | 2 |
| Travel pack | Sync chosen collections to a laptop that runs its own small server | 3 |
| Air-gap bundles | Signed exports with a file list and hashes, for isolated or OT networks | 3 |
| Feed and sitemap watching | New pages are archived when a site announces them, without a full crawl | 3 |
| Highlights and notes | Annotations tied to a capture, so they survive changes to the page | 3 |
| Proof of capture | Hash and trusted timestamp showing a page existed in this form on a date | 3 |
| AI access | A read-only MCP server so an assistant can search and cite your archive | 3 |
| Metrics | Prometheus endpoint for queue, errors, disk use and growth forecast | 3 |
| Replication | A second server keeps a full copy, with integrity checks and repair | 4 |
| Media capture | Hand video pages to an external downloader such as yt-dlp | 4 |
| Site scripts | Sandboxed WebAssembly plugins for sites that need special handling | 4 |

Air-gap bundles are the most distinctive. Vendor manuals, advisories and firmware notes could be collected on a connected server, reviewed, signed, and carried to a network with no internet access.

## Roadmap

Each phase ends with a test that has to pass, shown under its diamond. No dates are set.

![Diagram: Phase 2 is the first stable release (Four phases and the test that ends each one)](images/chart-7e60a392fa3cee72.png)

*The text below describes the image above and may be incomplete or inexact.*

+ 1\. Core
  + Proxy and replay
  + Storage and index
  + Free-space reserve
  + API and command line
  + Basic extension
+ A marked page opens with the network off · Scheduled crawls run and the disk reserve holds · A bundle verifies on an isolated machine
+ 2\. Daily use (highlighted)
  + Rules and crawler
  + Comparison, alerts
  + Native console
  + Quotas and cleanup
  + Search, link rescue
  + Bookmark import
+ 3\. On the move
  + Travel pack
  + Air-gap bundles
  + Feeds and notes
  + Proof of capture
  + Metrics, AI access
+ 4\. Extensible · Replication · Media capture · Site scripts
+ A lost server is rebuilt from its copy
+ 1\. Core → 2. Daily use
+ 2\. Daily use → 3. On the move
+ 3\. On the move → 4. Extensible

Phase 1 started with replay, because that is the hardest part. A throwaway prototype archived and replayed 20 varied sites before anything else was built. Its [findings](spike-0b-findings.md) shaped the replay, crawler and capture-quality sections above.

## Risks and open decision

### Risks

| Risk | Effect | Response |
| --- | --- | --- |
| Some sites replay badly | Broken pages offline | Keep a fixed set of test sites and run it on every release. Record which matching tier served each response |
| Bot protection rejects the proxy or crawler | Pages cannot be captured, or the block page is archived | Detect challenge pages and mark the capture failed. Bypass the host and store the page snapshot from the extension |
| The proxy library leaks or changes | Offline mode reaches the internet | Patch hudsucker until upstream has a hook. Test on every release that nothing leaves the proxy offline |
| Certificate authority key is stolen | Attacker can impersonate sites to your browser | Per-server key, encrypted storage, easy replacement |
| Index is damaged | Archive looks empty | Rebuild it from the manifests, and test that in every release |
| Copyright and personal data | Sharing an archive may not be allowed | Private by default, and exports are a deliberate step |

### Open decision

**Name.** A quick web search found no software called FeroVault. Check crates.io, GitHub and trademark registers before using it.
