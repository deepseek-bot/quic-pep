# Netcore N30 Pro Firmware Build Recipe (`n30pro-firmware` branch)

This orphan branch holds only the reproducible firmware build recipe for **Netcore N30 Pro** (MT7981B) based on `padavanonly/immortalwrt-mt798x-6.6` (`openwrt-24.10-6.6`) with AmneziaWG and `mt_wifi` security patches. No router configs, IPs, credentials, or private keys are stored here.

## Contents

- `.github/workflows/build-n30pro-awg.yml` — GitHub Actions workflow triggered on push to `n30pro-firmware`. Dry-run verifies custom `mt_wifi` patches at `--fuzz=0`, compiles the image + `kmod-amneziawg`, and publishes artifacts as a non-latest GitHub Release (`fw-YYYY.MM.DD-<sha>`).
- `netcore-n30-pro.config` — Seed `.config` (no secrets).
- `patches/mt_wifi/` — Extra `mt_wifi` patches layered on top of upstream `package/mtk/drivers/mt_wifi/patches/`:
  - `043-security-fix-piskuit.patch` — Ports the PiSKuit (`WPACheckAKM` AKM contamination, OWE PMKID NULL check, all-zero PMK Msg1 guard, `ecc_point_find_by_x` infinite-loop freeze, empty OWE ext IE rejection, and cross-BSS AssocReq `MacTableDeleteEntry` PMF kick) fixes onto `mt_wifi 7.6.6.1` (stacked cleanly on upstream SAEnguine patches `025`–`042`).

## Maintenance

- To add a new patch, place it under `patches/mt_wifi/` and push to `n30pro-firmware`.
- Once upstream `padavanonly/immortalwrt-mt798x-6.6` merges equivalent PiSKuit fixes, remove `patches/mt_wifi/043-security-fix-piskuit.patch` and push to trigger a clean rebuild.
