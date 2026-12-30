# bbr-sim — Virtual-Time QUIC Bottleneck & Impairment Simulator

Layer 1 ("学院派" algorithm verification) of the `quic-pep` two-layer test pipeline.
Runs real `quinn-proto` connections in virtual time to compare four variants side-by-side:

- `stock`: upstream `quinn-proto-0.11.19` BBR (and `cubic` for Cubic)
- `old`: patched variant with legacy `1_100_000_000` (+13.6% pacer slack)
- `mine`: exact `patches/quinn-proto-0.11.19.patch` from this repo
- `fix2`: repo patch + unconditional `allow_downward = !app_limited`

## Quick Start (GitHub Actions or local Linux/macOS with Rust >= 1.85)

```bash
./setup.sh ../../patches/quinn-proto-0.11.19.patch
./target/release/bbr-sim suite=all
```

Single custom scenario:
```bash
./target/release/bbr-sim flows=mine,cubic buf=1 secs=120 from=60 jitter_us=1000
./target/release/bbr-sim flows=mine loss_pct=8.0 reorder_pct=10.0 reorder_ms=140.0 secs=60 from=20
./target/release/bbr-sim flows=mine mbit=100 rate2=50 rate2at=20 buf=1 secs=50 from=25 timeline=5
```
