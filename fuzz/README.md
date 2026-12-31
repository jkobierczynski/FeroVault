# Fuzz targets

Fuzzing needs nightly Rust and cargo-fuzz (`cargo install cargo-fuzz`).
This directory is outside the main workspace and has its own Cargo.lock.

| Target | Checks |
| --- | --- |
| `urlnorm` | Canonical and normalised URLs are fixed points, and a URL matches the wildcard pattern that spells it out |
| `pattern` | Parsing and matching any pattern against any URL never panics |

Run one target for ten minutes:

```sh
cd fuzz
cargo +nightly fuzz run urlnorm corpus/urlnorm seeds/urlnorm -- -max_total_time=600
```

`seeds/` holds a few starting inputs and is committed. `corpus/` and
`artifacts/` are local. CI runs every target for 60 seconds on each push.
A crash input found by fuzzing becomes a case in the crate's table tests.

After changing a dependency of a fuzzed crate, run `cargo update -w` here
too, because CI checks that this Cargo.lock is current.
