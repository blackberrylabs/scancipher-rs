# Fuzz crate

Harnesses for the parser surfaces of `scancipher-core`, run with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer,
nightly):

| Target | Surface |
|---|---|
| `models_json` | report deserialization (`ScanReport`) |
| `parse_server_hello` | TLS ServerHello parser |
| `parse_alert` | TLS alert parser |
| `parse_client_hello` | TLS ClientHello parser |
| `handshake_messages` | handshake message splitter (record layer) |
| `certificate_der` | X.509 DER analysis (`cert::analyze_one`) |
| `rule_toml` | rule deserialization (same `toml` version as the product) |
| `scan_line` | the regex rule engine over arbitrary lines |

The seed corpus lives in `corpus/<target>/` and is committed: real
frames (ServerHello, ClientHello, alerts, a throwaway certificate)
plus truncated and garbage variants.

## The no-nightly interpretation (CI)

Continuous fuzzing needs a nightly toolchain, which the build
machines and the CI runners do not install. The phase 4 criterion
("the fuzz targets run crash-free on their initial corpus") is
therefore satisfied in two parts, recorded here as a decision:

- `cargo check` of this crate runs in CI, so a broken harness or a
  dependency drift is caught on every push;
- `crates/core/tests/fuzz_replay.rs` replays every seed plus three
  deterministic xorshift mutations per seed through the same
  surfaces on the stable toolchain, proving the no-panic property
  on the committed corpus in every CI run.

When nightly becomes available in CI, a scheduled job running
`cargo fuzz` for a bounded time replaces the second part.

## Running locally (nightly)

```bash
rustup toolchain install nightly
cargo +nightly fuzz run parse_server_hello -- -max_total_time=60
```
