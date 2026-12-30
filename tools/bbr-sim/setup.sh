#!/usr/bin/env bash
# Usage: ./setup.sh [path/to/quinn-proto-0.11.19.patch]
# Prepares four quinn-proto-0.11.19 variants side-by-side:
#   qstock - vanilla upstream quinn-proto 0.11.19 (BBR & Cubic)
#   qold   - patched variant with legacy 1_100_000_000 (+13.6% over-pacing)
#   qmine  - exact repo patch (current candidate under test)
#   qfix2  - repo patch + unconditional allow_downward = !app_limited
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PREPARE_ONLY=0
if [ "${1:-}" = "--prepare-only" ]; then
  PREPARE_ONLY=1
  shift
fi
PATCH_FILE="${1:-$SCRIPT_DIR/../../patches/quinn-proto-0.11.19.patch}"
PATCH_FILE="$(realpath "$PATCH_FILE")"
cd "$SCRIPT_DIR"

if [ ! -f q.crate ]; then
  curl -sSfL -o q.crate "https://static.crates.io/crates/quinn-proto/quinn-proto-0.11.19.crate"
fi

for name in qstock qold qmine qfix2; do
  rm -rf "$name" quinn-proto-0.11.19
  tar xzf q.crate
  mv quinn-proto-0.11.19 "$name"
  if [ "$name" != "qstock" ]; then
    (cd "$name" && patch -s -p1 < "$PATCH_FILE")
  fi
  python3 - "$name" <<'PY'
import re, sys
n = sys.argv[1]
p = n + '/Cargo.toml'
s = open(p).read()
s = s.replace('name = "quinn-proto"', f'name = "{n}"', 1)
s = s.replace('name = "quinn_proto"', f'name = "{n}"', 1)
s = re.sub(r'\n\[(\[example\]|dev-dependencies)[^\n]*\][\s\S]*?(?=\n\[|\Z)', '', s)
open(p, 'w').write(s)
PY
done

# Synthesize qold (legacy +13.6% pacer slack) for A/B regression comparison
sed -i 's|/ 1_250_000_000;|/ 1_100_000_000;|' qold/src/connection/mod.rs
grep -q '1_100_000_000' qold/src/connection/mod.rs

# Synthesize qfix2 (unconditional allow_downward = !app_limited) for A/B loss-collapse comparison
sed -i 's|let allow_downward = (!app_limited .*|let allow_downward = !app_limited|' qfix2/src/congestion/bbr/bw_estimation.rs
grep -q 'let allow_downward = !app_limited$' qfix2/src/congestion/bbr/bw_estimation.rs

if [ "$PREPARE_ONLY" -eq 0 ]; then
  cargo build --release
fi
