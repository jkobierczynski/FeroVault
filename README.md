# FeroVault

FeroVault is a self-hosted web archive that works as a proxy. Pages you
mark, or that match a rule, are stored on your server and replayed at their
original URL, online or offline.

It has three parts: a headless Rust server, a browser extension, and a
native Rust admin console that manages one or more servers remotely. All
parts run on Windows, Linux and macOS.

**Status: early development.** Nothing works yet. The workspace is a
skeleton for phase 0 of the [build plan](docs/PLAN.md).

## Documents

- [Design](docs/DESIGN.md): what FeroVault does and why
- [Build plan](docs/PLAN.md): phases, steps and open questions
- [Contributing](CONTRIBUTING.md): how to build, test and send changes

## Layout

| Path | Contents |
| --- | --- |
| `crates/store` | Content-addressed storage and index |
| `crates/urlnorm` | URL normalisation and matching |
| `crates/rules` | Archive rules |
| `crates/proxy` | Intercepting proxy, recorder and replay |
| `crates/ca` | Interception certificate authority |
| `crates/crawler` | Crawler |
| `crates/compare` | Capture comparison and alerts |
| `crates/api` | Admin API types |
| `crates/client` | Admin API client |
| `crates/server` | `ferovault-server`, the server |
| `crates/cli` | `ferovault`, the command-line tool |
| `crates/console` | `ferovault-console`, the admin console |

## Licence

FeroVault is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. See [LICENSE](LICENSE).
