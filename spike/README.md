# Replay spike (step 0b)

Throwaway code for [docs/PLAN.md](../docs/PLAN.md) step 0b. It is kept
here as a record of how the findings in
[docs/spike-0b-findings.md](../docs/spike-0b-findings.md) were produced.
It is not part of the workspace, CI does not build it, and it has no tests
and no security. Do not build on it.

| Path | Contents |
| --- | --- |
| `proxy/` | `fv-spike`, a hudsucker proxy with two modes, `record` and `replay` |
| `driver/run.js` | Records each corpus site, then replays it offline now, 30 days later, and 30 days later with a frozen clock |
| `driver/report.js` | Turns a run into a Markdown table |
| `corpus.json` | The 20 sites |

## Running it

You need Rust, Node 20 or later, and Playwright's Chromium.

```sh
(cd proxy && cargo build --release)
cd driver
npm ci
npx playwright install chromium-headless-shell
node run.js ../runs/r1              # all sites; or name some: node run.js ../runs/r1 hn wikipedia
HIDPI=1 node run.js ../runs/r1      # replay an existing run on a 2x screen
node report.js ../runs/r1
```

Each site gets a directory under `runs/` containing:

- `index.jsonl` and `blobs/`: the store
- the proxy logs: `record.jsonl` and `replay*.jsonl`
- screenshots and page text
- `result.json`

The proxy listens on 127.0.0.1:8901. Its CA is created in the run directory
the first time it starts. The browser ignores certificate errors, so no CA
needs to be installed.
