#!/usr/bin/env bash
# Build the DXP4800 Plus host image with mkosi.
#
# Usage: ./build.sh [--format disk|tar|all] [--output-dir DIR]
#
# Reads builder/version.conf, pins APT to the configured Debian snapshot for
# reproducibility, exports SOURCE_DATE_EPOCH, then runs mkosi. Default builds
# both artifacts:
#   out/dxp4800-host_<version>.raw  (bootable disk image for QEMU tests)
#   out/dxp4800-host_<version>.tar.gz (gzip rootfs payload deployed by the updater)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

FORMAT="all"
OUTPUT_DIR="${REPO_ROOT}/out"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --format)
            FORMAT="${2:?missing value for --format}"; shift 2 ;;
        --output-dir)
            OUTPUT_DIR="${2:?missing value for --output-dir}"; shift 2 ;;
        -h|--help)
            sed -n '2,12p' "$0"; exit 0 ;;
        *)
            echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "${FORMAT}" in
    disk|tar|all) ;;
    *) echo "error: --format must be one of: disk, tar, all" >&2; exit 2 ;;
esac

# shellcheck disable=SC1091
source "${SCRIPT_DIR}/version.conf"
: "${IMAGE_VERSION:?IMAGE_VERSION must be set in version.conf}"
: "${SNAPSHOT_DATE:?SNAPSHOT_DATE must be set in version.conf}"
SNAPSHOT_TIME="${SNAPSHOT_TIME:-000000}"

# Pinned out-of-tree it87 driver (ITE IT8613E sensors): the tarball is
# fetched here on the host (build scripts run without network) and staged
# next to this script, where mkosi.build picks it up via $SRCDIR and
# re-verifies hash + commit before compiling. The staging file is
# re-downloaded on every build and removed on exit (trap + gitignore), so
# it can never go stale or be committed.
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/it87-driver.conf"
: "${IT87_UPSTREAM_URL:?IT87_UPSTREAM_URL must be set in it87-driver.conf}"
: "${IT87_TAG:?IT87_TAG must be set in it87-driver.conf}"
: "${IT87_COMMIT:?IT87_COMMIT must be set in it87-driver.conf}"
: "${IT87_SHA256:?IT87_SHA256 must be set in it87-driver.conf}"
IT87_STAGING="${SCRIPT_DIR}/.it87-driver.tar.gz"
cleanup_it87_staging() { rm -f "${IT87_STAGING}"; }
# Pinned out-of-tree ugreen LEDs controller module (alpha.11, bay + power
# LEDs): same fetch-verify-stage shape as it87 above; mkosi.build compiles
# kmod/led-ugreen.c and re-verifies hash + commit inside the image build.
# Staged and removed on exit like the it87 file (never stale, never
# committed).
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/ugreen-leds-driver.conf"
: "${UGREEN_LEDS_UPSTREAM_URL:?UGREEN_LEDS_UPSTREAM_URL must be set in ugreen-leds-driver.conf}"
: "${UGREEN_LEDS_TAG:?UGREEN_LEDS_TAG must be set in ugreen-leds-driver.conf}"
: "${UGREEN_LEDS_COMMIT:?UGREEN_LEDS_COMMIT must be set in ugreen-leds-driver.conf}"
: "${UGREEN_LEDS_SHA256:?UGREEN_LEDS_SHA256 must be set in ugreen-leds-driver.conf}"
UGREEN_LEDS_STAGING="${SCRIPT_DIR}/.ugreen-leds-driver.tar.gz"
cleanup_ugreen_leds_staging() { rm -f "${UGREEN_LEDS_STAGING}"; }
STUB_PKGDIR="${SCRIPT_DIR}/mkosi.packages"
cleanup_stub_pkg() { rm -rf "${STUB_PKGDIR}"; }
# Site updater payload (alpha.13): mkosi.build runs in a sandbox where only
# builder/ is visible (via $SRCDIR) — it cannot reach ../updater or
# ../site-services. Stage the repo files next to this script first (same
# fetch-verify-stage shape as the driver tarballs above): the exact set
# mkosi.build copies into the image, verified here, removed on exit.
SITE_PAYLOAD="${SCRIPT_DIR}/.site-payload"
cleanup_site_payload() { rm -rf "${SITE_PAYLOAD}"; }
# Pinned sops binary (alpha.14 §2): Debian ships no sops package, so the
# image stages the upstream release binary. Same fetch-verify-stage shape
# as the driver tarballs above: re-downloaded every build, hash-verified
# here and again inside mkosi.build, removed on exit (never stale, never
# committed).
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/sops-bin.conf"
: "${SOPS_UPSTREAM_URL:?SOPS_UPSTREAM_URL must be set in sops-bin.conf}"
: "${SOPS_TAG:?SOPS_TAG must be set in sops-bin.conf}"
: "${SOPS_SHA256:?SOPS_SHA256 must be set in sops-bin.conf}"
SOPS_STAGING="${SCRIPT_DIR}/.sops-linux.amd64"
cleanup_sops_staging() { rm -f "${SOPS_STAGING}"; }
trap 'cleanup_it87_staging; cleanup_ugreen_leds_staging; cleanup_stub_pkg; cleanup_site_payload; cleanup_sops_staging' EXIT
echo "==> fetching pinned it87 driver (${IT87_TAG})"
curl -fsSL -o "${IT87_STAGING}" "${IT87_UPSTREAM_URL}"
echo "${IT87_SHA256}  ${IT87_STAGING}" | sha256sum -c -
# Fail fast on a commit mismatch here too (mkosi.build repeats this proof
# inside the image build): the codeload tarball embeds the archived commit
# in the pax 'comment' header.
IT87_STAGED_COMMIT="$(python3 - "${IT87_STAGING}" <<'EOF'
import sys
import tarfile
with tarfile.open(sys.argv[1]) as t:
    print(t.getmembers()[0].pax_headers.get("comment", ""))
EOF
)"
if [[ "${IT87_STAGED_COMMIT}" != "${IT87_COMMIT}" ]]; then
    echo "error: it87 tarball commit '${IT87_STAGED_COMMIT}'" \
        "!= pinned ${IT87_COMMIT}" >&2
    exit 1
fi
echo "it87 driver: ${IT87_TAG} @ ${IT87_COMMIT} (verified)"
echo "==> fetching pinned ugreen LEDs driver (${UGREEN_LEDS_TAG})"
curl -fsSL -o "${UGREEN_LEDS_STAGING}" "${UGREEN_LEDS_UPSTREAM_URL}"
echo "${UGREEN_LEDS_SHA256}  ${UGREEN_LEDS_STAGING}" | sha256sum -c -
# Same pax-comment commit proof as it87 (mkosi.build repeats it inside).
UGREEN_LEDS_STAGED_COMMIT="$(python3 - "${UGREEN_LEDS_STAGING}" <<'EOF'
import sys
import tarfile
with tarfile.open(sys.argv[1]) as t:
    print(t.getmembers()[0].pax_headers.get("comment", ""))
EOF
)"
if [[ "${UGREEN_LEDS_STAGED_COMMIT}" != "${UGREEN_LEDS_COMMIT}" ]]; then
    echo "error: ugreen LEDs tarball commit '${UGREEN_LEDS_STAGED_COMMIT}'" \
        "!= pinned ${UGREEN_LEDS_COMMIT}" >&2
    exit 1
fi
echo "ugreen LEDs driver: ${UGREEN_LEDS_TAG} @ ${UGREEN_LEDS_COMMIT} (verified)"
echo "==> fetching pinned sops binary (${SOPS_TAG})"
curl -fsSL -o "${SOPS_STAGING}" "${SOPS_UPSTREAM_URL}"
echo "${SOPS_SHA256}  ${SOPS_STAGING}" | sha256sum -c -
chmod +x "${SOPS_STAGING}"
# Prove the staged bytes execute as sops (not just hash-equal): the image
# decryptor is proven before it ever ships. Capture-then-grep (never a
# live pipe into grep -q: SIGPIPE under pipefail, see SC2337).
SOPS_VER_OUT="$("${SOPS_STAGING}" --version 2>&1)"
grep -qF "${SOPS_TAG#v}" <<< "${SOPS_VER_OUT}" \
    || { echo "error: staged sops does not report ${SOPS_TAG}" >&2; exit 1; }
echo "sops binary: ${SOPS_TAG} (verified, executes)"

# Local zfs-modules stub (alpha.8): zfs-zed hard-depends on
# "zfs-modules | zfs-dkms", and zfs-modules is purely virtual in Debian, so
# installing zfs-zed alone would resolve the alternative to zfs-dkms and
# drag dkms, dpkg-dev, make, patch (and libc6-dev) into the thin host.
# The real modules come from the zfs-dkms SOURCES in mkosi.build, so this
# empty package only provides the virtual name. Assembled here with
# dpkg-deb (host essential) into mkosi.packages/ (auto-consumed by mkosi)
# and removed on exit like the it87 staging file, so it can never go stale
# or be committed.
STUB_SRC="${SCRIPT_DIR}/zfs-modules-stub"
[[ -f "${STUB_SRC}/DEBIAN/control" ]] \
    || { echo "error: zfs-modules stub control missing: ${STUB_SRC}/DEBIAN/control" >&2; exit 1; }
mkdir -p "${STUB_PKGDIR}"
rm -f "${STUB_PKGDIR}"/dxp4800-zfs-modules_*.deb
# Filename derives from the control file (single source of truth).
STUB_VER="$(awk '$1 == "Version:" {print $2; exit}' "${STUB_SRC}/DEBIAN/control")"
STUB_ARCH="$(awk '$1 == "Architecture:" {print $2; exit}' "${STUB_SRC}/DEBIAN/control")"
[[ -n "${STUB_VER}" && -n "${STUB_ARCH}" ]] \
    || { echo "error: cannot read Version/Architecture from stub control" >&2; exit 1; }
# dpkg-deb refuses a setgid control dir (a repo checkout under a setgid
# parent inherits 2775): normalize to 0755 before packaging.
chmod -R g-s "${STUB_SRC}" 2>/dev/null || true
dpkg-deb --root-owner-group -b "${STUB_SRC}" "${STUB_PKGDIR}/dxp4800-zfs-modules_${STUB_VER}_${STUB_ARCH}.deb" >/dev/null
echo "zfs-modules stub: $(ls "${STUB_PKGDIR}"/dxp4800-zfs-modules_*.deb) (Provides: zfs-modules for zfs-zed)"

# Repackaged zfsutils-linux without the python3 hard-dependency (review3
# item-2): Debian's zfsutils-linux Depends: python3 unconditionally, but on
# this host the only python consumers are the optional stats helpers
# (usr/sbin/arcstat, usr/sbin/dbufstat, usr/bin/arc_summary,
# usr/bin/zilstat — verified by grep on the snapshot deb; core zfs/zpool/
# zdb/zhack/zgenhostid/mount.zfs link no python and print no python
# strings). The repack drops `python3` from Depends, deletes those four
# helpers, and bumps the version with +dxp4800.1 so apt prefers it over
# the snapshot original. Fetch + repack run here on the host (same
# fetch-verify-stage shape as the driver tarballs): the snapshot
# Packages.gz is the source of truth for the Filename, so a snapshot bump
# cannot silently fetch a stale pool path. mkosi.packages/ is
# auto-consumed by mkosi; everything is removed on exit like the stub.
echo "==> repackaging zfsutils-linux without python3 (${SNAPSHOT_DATE}T${SNAPSHOT_TIME}Z)"
ZFS_SNAP="${SNAPSHOT_DATE}T${SNAPSHOT_TIME}Z"
ZFS_PACKAGES_GZ="$(mktemp)"
ZFS_INRELEASE="$(mktemp)"
ZFS_REPACK_WORK="$(mktemp -d)"
trap 'rm -f "${ZFS_PACKAGES_GZ}" "${ZFS_INRELEASE}"; rm -rf "${ZFS_REPACK_WORK}"' RETURN
curl -fsSL -o "${ZFS_PACKAGES_GZ}" \
  "https://snapshot.debian.org/archive/debian/${ZFS_SNAP}/dists/trixie/contrib/binary-amd64/Packages.gz"
# Review5 item-5: verify Packages.gz itself against the snapshot InRelease
# index (same snapshot, same dist). A Packages.gz that does not match the
# index fails closed before any stanza is trusted.
curl -fsSL -o "${ZFS_INRELEASE}" \
  "https://snapshot.debian.org/archive/debian/${ZFS_SNAP}/dists/trixie/InRelease"
# Review7 item-5: the fetched index must equal the repo-internal pin
# (builder/version.conf ZFS_INRELEASE_SHA256) before anything is trusted
# from it — not just self-consistent with the file itself. A snapshot
# archive is immutable, so a mismatch is a transport/proxy corruption
# (or a wrong timestamp) and fails closed here.
: "${ZFS_INRELEASE_SHA256:?ZFS_INRELEASE_SHA256 must be set in version.conf}"
echo "${ZFS_INRELEASE_SHA256}  ${ZFS_INRELEASE}" | sha256sum -c - \
  || { echo "error: snapshot InRelease SHA256 mismatch (want the version.conf pin)" >&2; exit 1; }
echo "snapshot InRelease matches the version.conf SHA256 pin"
# Review6 item-5: InRelease authenticity (repo pin + signature presence +
# keyring verification when available). The snapshot timestamp and the
# ZFS_INRELEASE_SHA256 pin above are the repo anchors; the index must be
# a clearsigned document carrying that date, and the Packages.gz hash must
# match it. When the Debian archive keyring is present, verify the
# clearsign for real; otherwise the signature-block presence + pinned-hash
# match is the recorded check (transport is HTTPS to snapshot.debian.org).
grep -q "BEGIN PGP SIGNATURE" "${ZFS_INRELEASE}" \
  || { echo "error: snapshot InRelease lacks a PGP signature block" >&2; exit 1; }
if command -v gpgv >/dev/null 2>&1 && [[ -f /usr/share/keyrings/debian-archive-keyring.gpg ]]; then
  # InRelease is clearsigned (not detached): verify the single file.
  # The snapshot archive key may be absent from the runner keyring
  # (EDDSA snapshot key): a missing-key failure degrades to the
  # signature-block + hash/size match below (transport is HTTPS to
  # snapshot.debian.org, the timestamp is the repo pin), while a BAD
  # signature still fails closed.
  if _gpgv_out="$(gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg "${ZFS_INRELEASE}" 2>&1)"; then
    echo "snapshot InRelease PGP signature verified (debian-archive-keyring)"
  elif grep -qi "no public key" <<<"${_gpgv_out}"; then
    echo "snapshot InRelease carries a PGP signature block (archive key absent from the runner keyring: hash+size match is the recorded check)"
  else
    printf '%s\n' "${_gpgv_out}" >&2
    echo "error: snapshot InRelease PGP verification failed" >&2; exit 1
  fi
else
  echo "snapshot InRelease carries a PGP signature block (keyring absent: hash+size match is the recorded check)"
fi
ZFS_PKG_ENTRY="$(grep -E '^[[:space:]]*[0-9a-f]{64}[[:space:]]+[0-9]+[[:space:]]+contrib/binary-amd64/Packages\.gz$' "${ZFS_INRELEASE}" | head -n 1)"
[[ -n "${ZFS_PKG_ENTRY}" ]] \
  || { echo "error: Packages.gz entry missing from snapshot InRelease" >&2; exit 1; }
ZFS_PKG_HASH="$(printf '%s\n' "${ZFS_PKG_ENTRY}" | awk '{print $1}')"
ZFS_PKG_SIZE="$(printf '%s\n' "${ZFS_PKG_ENTRY}" | awk '{print $2}')"
echo "${ZFS_PKG_HASH}  ${ZFS_PACKAGES_GZ}" | sha256sum -c - \
  || { echo "error: snapshot Packages.gz SHA256 mismatch (index)" >&2; exit 1; }
[[ "$(stat -c %s "${ZFS_PACKAGES_GZ}")" == "${ZFS_PKG_SIZE}" ]] \
  || { echo "error: snapshot Packages.gz size $(stat -c %s "${ZFS_PACKAGES_GZ}") != index ${ZFS_PKG_SIZE}" >&2; exit 1; }
echo "snapshot Packages.gz verified against InRelease (SHA256+size)"
ZFS_FILENAME="$(gzip -dc "${ZFS_PACKAGES_GZ}" | awk '/^Package: zfsutils-linux$/{found=1} found && /^Filename: /{print $2; exit}')"
[[ -n "${ZFS_FILENAME}" ]] \
  || { echo "error: zfsutils-linux Filename not in snapshot Packages.gz" >&2; exit 1; }
echo "zfsutils snapshot deb: ${ZFS_FILENAME}"
curl -fsSL -o "${ZFS_REPACK_WORK}/orig.deb" \
  "https://snapshot.debian.org/archive/debian/${ZFS_SNAP}/${ZFS_FILENAME}"
# Supply-chain verification (review4 item-4): the stanza's SHA256/MD5sum
# and size must match the downloaded bytes before the deb enters
# mkosi.packages. A snapshot pool mismatch fails closed here, never as
# a silent wrong-version install.
ZFS_STANZA="$(gzip -dc "${ZFS_PACKAGES_GZ}" | awk '/^Package: zfsutils-linux$/{found=1} found{print} found && /^$/{exit}')"
ZFS_SHA256="$(printf '%s\n' "${ZFS_STANZA}" | awk '$1 == "SHA256:" {print $2; exit}')"
ZFS_MD5="$(printf '%s\n' "${ZFS_STANZA}" | awk '$1 == "MD5sum:" {print $2; exit}')"
ZFS_SIZE="$(printf '%s\n' "${ZFS_STANZA}" | awk '$1 == "Size:" {print $2; exit}')"
[[ -n "${ZFS_SHA256}" && -n "${ZFS_SIZE}" ]] \
  || { echo "error: zfsutils stanza lacks SHA256/Size (${ZFS_FILENAME})" >&2; exit 1; }
echo "${ZFS_SHA256}  ${ZFS_REPACK_WORK}/orig.deb" | sha256sum -c - \
  || { echo "error: zfsutils deb SHA256 mismatch (${ZFS_FILENAME})" >&2; exit 1; }
if [[ -n "${ZFS_MD5}" ]]; then
  echo "${ZFS_MD5}  ${ZFS_REPACK_WORK}/orig.deb" | md5sum -c - \
    || { echo "error: zfsutils deb MD5 mismatch (${ZFS_FILENAME})" >&2; exit 1; }
fi
_actual_size="$(stat -c %s "${ZFS_REPACK_WORK}/orig.deb")"
[[ "${_actual_size}" == "${ZFS_SIZE}" ]] \
  || { echo "error: zfsutils deb size ${_actual_size} != stanza ${ZFS_SIZE}" >&2; exit 1; }
echo "zfsutils supply chain verified (SHA256+MD5+size match the snapshot stanza)"
dpkg-deb -R "${ZFS_REPACK_WORK}/orig.deb" "${ZFS_REPACK_WORK}/repack"
ORIG_VER="$(awk '$1 == "Version:" {print $2; exit}' "${ZFS_REPACK_WORK}/repack/DEBIAN/control")"
[[ -n "${ORIG_VER}" ]] || { echo "error: cannot read zfsutils Version" >&2; exit 1; }
# Inventory proof (recorded for the PR body): only the stats helpers use python.
echo "--- zfsutils python inventory (snapshot ${ORIG_VER}) ---"
grep -rIl "python3" "${ZFS_REPACK_WORK}/repack/usr" 2>/dev/null || echo "(no python refs)"
# Core tools must not need the interpreter (link + strings proof).
# Capture-then-grep (never `ldd | grep -q`: SIGPIPE under pipefail).
for _b in zfs zpool zdb zhack zgenhostid mount.zfs; do
  if [[ -e "${ZFS_REPACK_WORK}/repack/usr/sbin/${_b}" ]]; then
    _ldd_out="$(ldd "${ZFS_REPACK_WORK}/repack/usr/sbin/${_b}" 2>/dev/null || true)"
    if grep -qi python <<<"${_ldd_out}"; then
      echo "error: ${_b} links python" >&2
      exit 1
    fi
    _str_out="$(strings "${ZFS_REPACK_WORK}/repack/usr/sbin/${_b}" 2>/dev/null || true)"
    if grep -qi python <<<"${_str_out}"; then
      echo "error: ${_b} embeds python" >&2
      exit 1
    fi
  fi
done
echo "core zfs/zpool/zdb/zhack/zgenhostid/mount.zfs: no python linkage/strings"
sed -i "s/^Version: .*/Version: ${ORIG_VER}+dxp4800.1/" "${ZFS_REPACK_WORK}/repack/DEBIAN/control"
sed -i "s/, python3,/,/" "${ZFS_REPACK_WORK}/repack/DEBIAN/control"
grep -q ", python3" "${ZFS_REPACK_WORK}/repack/DEBIAN/control" \
  && { echo "error: python3 Depends removal failed" >&2; exit 1; }
grep -qiE '(^|[, ])python3($|[, ])' "${ZFS_REPACK_WORK}/repack/DEBIAN/control" \
  && { echo "error: python3 remains in Depends (word match)" >&2; exit 1; }
rm -f "${ZFS_REPACK_WORK}/repack/usr/sbin/arcstat" \
  "${ZFS_REPACK_WORK}/repack/usr/sbin/dbufstat" \
  "${ZFS_REPACK_WORK}/repack/usr/bin/arc_summary" \
  "${ZFS_REPACK_WORK}/repack/usr/bin/zilstat"
# Belt and braces: the helpers must be gone by BASENAME anywhere under
# usr (a pool reshuffle that relocates one must not slip through the
# four exact paths above).
for _helper in arcstat dbufstat arc_summary zilstat; do
  find "${ZFS_REPACK_WORK}/repack/usr" -name "${_helper}" -delete 2>/dev/null || true
done
# Review5 item-5 widened absence: any interpreter, any lib tree, any
# helper basename, any staged script/bytecode — not just the four exact
# tar paths CI used to check.
if grep -rIl "python3" "${ZFS_REPACK_WORK}/repack/usr" 2>/dev/null; then
  echo "error: python refs remain after repack" >&2
  exit 1
fi
_ZFS_PY_LEFT="$(find "${ZFS_REPACK_WORK}/repack/usr" \( -name 'python*' -o -name '*.py' -o -name '*.pyc' \) 2>/dev/null || true)"
if [[ -n "${_ZFS_PY_LEFT}" ]]; then
  echo "error: python-named files remain after repack:" >&2
  printf '%s\n' "${_ZFS_PY_LEFT}" >&2
  exit 1
fi
for _helper in arcstat dbufstat arc_summary zilstat; do
  _helper_hit="$(find "${ZFS_REPACK_WORK}/repack/usr" -name "${_helper}" -print -quit 2>/dev/null || true)"
  if [[ -n "${_helper_hit}" ]]; then
    echo "error: stats helper ${_helper} remains after repack (${_helper_hit})" >&2
    exit 1
  fi
done
# Regenerate md5sums for the edited tree (review4 item-4): the extracted
# stanza lists the four removed helpers, so a stale md5sums would fail
# the install. Rebuild it from the actual files.
( cd "${ZFS_REPACK_WORK}/repack" && find usr -type f -exec md5sum {} + | sort -k2 > DEBIAN/md5sums )
echo "zfsutils md5sums regenerated ($(wc -l < "${ZFS_REPACK_WORK}/repack/DEBIAN/md5sums") files)"
dpkg-deb --root-owner-group -b "${ZFS_REPACK_WORK}/repack" \
  "${STUB_PKGDIR}/zfsutils-linux_${ORIG_VER}+dxp4800.1_amd64.deb" >/dev/null
echo "zfsutils repack: $(ls "${STUB_PKGDIR}"/zfsutils-linux_*+dxp4800.1_*.deb) (no python3 Depends, stats helpers removed)"
rm -f "${ZFS_PACKAGES_GZ}" "${ZFS_INRELEASE}"
rm -rf "${ZFS_REPACK_WORK}"
trap - RETURN
trap 'cleanup_it87_staging; cleanup_ugreen_leds_staging; cleanup_stub_pkg; cleanup_site_payload; cleanup_sops_staging' EXIT

echo "==> staging site updater payload (updater + site-services)"
rm -rf "${SITE_PAYLOAD}"
mkdir -p "${SITE_PAYLOAD}/updater" "${SITE_PAYLOAD}/site-services"
cp -a "${SCRIPT_DIR}/../updater/update.sh" \
   "${SCRIPT_DIR}/../updater/provision-admin.sh" \
   "${SITE_PAYLOAD}/updater/"
# Rust updater binaries (alpha.15: the updater path is Python-free — the site
# converger/fetcher ship as compiled binaries, not .py). Built on the
# CI runner before build.sh runs (ci.yml "Build Rust updater/tool
# binaries"); the file names below are the deployment names.
SITE_BINS="${SCRIPT_DIR}/../rust/target/release"
for bin in dxp4800-site-converge dxp4800-site-fetch; do
    [[ -x "${SITE_BINS}/${bin}" ]] \
        || { echo "error: missing Rust bin ${SITE_BINS}/${bin} (build the workspace first)" >&2; exit 1; }
    cp -a "${SITE_BINS}/${bin}" "${SITE_PAYLOAD}/updater/${bin}"
done
# Image JSON helper (boot-complete / early-config / converge-onfailure
# call it at /usr/libexec/dxp4800/dxp4800-json, never python3).
[[ -x "${SITE_BINS}/dxp4800-json" ]] \
    || { echo "error: missing Rust bin ${SITE_BINS}/dxp4800-json (build the workspace first)" >&2; exit 1; }
cp -a "${SITE_BINS}/dxp4800-json" "${SITE_PAYLOAD}/updater/dxp4800-json"
# cp -a (not cp -r): defined metadata behavior across implementations.
# The tree copy runs BEFORE the Rust bin copies below: the payload's
# notify-send/gate-watch/gmail-auth ARE the compiled binaries, never a
# tree copy of a script that happens to share the name.
cp -a "${SCRIPT_DIR}/../site-services/." "${SITE_PAYLOAD}/site-services/"
# Service binaries ride the same payload under their unit ExecStart
# names (extensionless, matching the deployed /usr/libexec paths).
for svc_bin in "notify/notify-send:notify-send" "notify/gate-watch:gate-watch" "notify/gmail-auth:gmail-auth" "notify/notify-core:dxp4800-notify-core" "notify/notify-channel:notify-channel" "notify/notify-enqueue:notify-enqueue"; do
    svc="${svc_bin%%:*}"
    bin="${svc_bin##*:}"
    [[ -x "${SITE_BINS}/${bin}" ]] \
        || { echo "error: missing Rust bin ${SITE_BINS}/${bin} (build the workspace first)" >&2; exit 1; }
    cp -a "${SITE_BINS}/${bin}" "${SITE_PAYLOAD}/site-services/${svc}"
done
# The staged updater payload is binaries + shell now (no python on
# the image): prove every staged binary is an executable ELF with the
# expected name instead of compiling anything.
for staged in "${SITE_PAYLOAD}"/updater/dx* "${SITE_PAYLOAD}"/site-services/notify/notify-send "${SITE_PAYLOAD}"/site-services/notify/gate-watch "${SITE_PAYLOAD}"/site-services/notify/gmail-auth "${SITE_PAYLOAD}"/site-services/notify/notify-core "${SITE_PAYLOAD}"/site-services/notify/notify-channel "${SITE_PAYLOAD}"/site-services/notify/notify-enqueue; do
    [[ -x "${staged}" ]] || { echo "error: staged updater payload not executable: ${staged}" >&2; exit 1; }
    [[ "$(head -c 4 "${staged}")" == "$(printf '\177ELF')" ]] \
        || { echo "error: staged updater payload not an ELF binary: ${staged}" >&2; exit 1; }
done
echo "site payload staged: $(find "${SITE_PAYLOAD}" -type f | wc -l) files"

if ! [[ "${SNAPSHOT_DATE}" =~ ^[0-9]{8}$ ]]; then
    echo "error: SNAPSHOT_DATE must be YYYYMMDD, got: ${SNAPSHOT_DATE}" >&2
    exit 2
fi

# SOURCE_DATE_EPOCH: midnight UTC of the snapshot day. Clamps file mtimes
# inside the image (mkosi honors SOURCE_DATE_EPOCH from the environment).
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH="$(date -u -d "${SNAPSHOT_DATE} ${SNAPSHOT_TIME:0:2}:${SNAPSHOT_TIME:2:2}:${SNAPSHOT_TIME:4:2}" +%s)"
echo "IMAGE_VERSION=${IMAGE_VERSION}"
echo "SNAPSHOT_DATE=${SNAPSHOT_DATE}"
echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"

SNAPSHOT_ID="${SNAPSHOT_DATE}T${SNAPSHOT_TIME}Z"
if ! [[ "${SNAPSHOT_ID}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
    echo "error: SNAPSHOT_DATE/TIME must form YYYYMMDDTHHMMSSZ, got: ${SNAPSHOT_ID}" >&2
    exit 2
fi

# Inject the snapshot ID + version as a generated drop-in so the static
# mkosi.conf stays free of dates. This file is gitignored on purpose:
# version.conf is the single source of truth. mkosi resolves Snapshot=
# against snapshot.debian.org natively (no explicit mirror needed).
mkdir -p "${SCRIPT_DIR}/mkosi.conf.d"
cat > "${SCRIPT_DIR}/mkosi.conf.d/99-snapshot.conf" <<EOF
# Generated by build.sh from version.conf - do not edit, do not commit.
[Distribution]
Snapshot=${SNAPSHOT_ID}

[Output]
ImageVersion=${IMAGE_VERSION}
EOF

mkdir -p "${OUTPUT_DIR}"

if ! command -v "${MKOSI_BIN:-mkosi}" >/dev/null 2>&1 && [[ -z "${MKOSI_BIN:-}" ]]; then
    echo "error: mkosi is not installed (CI installs mkosi ${MKOSI_VERSION:-<see .github/workflows/ci.yml>}; or set MKOSI_BIN)" >&2
    exit 1
fi
MKOSI_BIN="${MKOSI_BIN:-mkosi}"
"${MKOSI_BIN}" --version 2>/dev/null || true

build_one() {
    local fmt="$1"
    # Each format builds into its own output directory: mkosi records build
    # history per output directory, and sharing one directory between the
    # disk and tar invocations makes the second build exit silently as
    # "already built". Artifacts are consolidated into OUTPUT_DIR afterwards.
    # (The SHARED incremental tree cache is separate: same cache key for
    # both formats — distro~release~arch~image, no format component — so
    # the tar invocation reuses the disk invocation's cached OS tree and
    # skips the package installation. Output dirs stay split regardless.)
    local subdir="${OUTPUT_DIR}/.${fmt}"
    mkdir -p "${subdir}"
    echo "==> mkosi build (format=${fmt})"
    # Optional persistent cache (CI sets MKOSI_CACHE_DIR to a workspace
    # path restored from actions/cache): reused package downloads and base
    # tree across runs with identical builder/ inputs. Unset locally keeps
    # mkosi's default (~/.cache/mkosi).
    CACHE_ARGS=()
    if [[ -n "${MKOSI_CACHE_DIR:-}" ]]; then
        mkdir -p "${MKOSI_CACHE_DIR}"
        CACHE_ARGS+=(--cache-dir="${MKOSI_CACHE_DIR}")
        echo "mkosi cache dir: ${MKOSI_CACHE_DIR}"
    fi
    # Incremental reuse is declared in mkosi.conf ([Build] Incremental=yes);
    # MKOSI_INCREMENTAL=0 forces this one build back to a full install
    # (debugging escape hatch; the cache dir itself is left alone).
    INCR_ARGS=()
    if [[ "${MKOSI_INCREMENTAL:-1}" == "0" ]]; then
        INCR_ARGS+=(--incremental=no)
        echo "mkosi incremental: disabled for this build (MKOSI_INCREMENTAL=0)"
    else
        echo "mkosi incremental: enabled (tar reuses the disk build's cached tree)"
    fi
    # MKOSI_DEBUG=1 enables mkosi --debug (verbose step/command logging).
    if [[ "${MKOSI_DEBUG:-0}" == "1" ]]; then
        (cd "${SCRIPT_DIR}" && "${MKOSI_BIN}" build --debug "${CACHE_ARGS[@]}" "${INCR_ARGS[@]}" --format="${fmt}" --output-directory="${subdir}")
    else
        (cd "${SCRIPT_DIR}" && "${MKOSI_BIN}" build "${CACHE_ARGS[@]}" "${INCR_ARGS[@]}" --format="${fmt}" --output-directory="${subdir}")
    fi
    # A build may (re)write its package manifest next to the artifact.
    local m
    for m in "${subdir}"/*.manifest*; do
        [[ -e "${m}" ]] || continue
        mv "${m}" "${OUTPUT_DIR}/manifest-${fmt}.json"
        echo "manifest (${fmt}): $(basename "${m}") -> manifest-${fmt}.json"
    done
    # Fail loudly if the expected artifact is missing (never silently
    # continue with a half-built set).
    if ! compgen -G "${subdir}/dxp4800-host*" > /dev/null; then
        echo "error: no dxp4800-host* artifact produced for format=${fmt} in ${subdir}" >&2
        ls -la "${subdir}" >&2 || true
        exit 1
    fi
    # Consolidate versioned artifacts (and the unversioned convenience
    # symlink mkosi maintains) into the shared output directory.
    mv "${subdir}"/dxp4800-host* "${OUTPUT_DIR}/"
    rmdir "${subdir}" 2>/dev/null || true
}

# Both artifacts must come from the same package set: same snapshot, same
# seed, same SOURCE_DATE_EPOCH, back to back — and since alpha.11 the same
# incremental tree (the tar invocation reuses the disk invocation's cached
# OS tree, so same-tree is structural, not just same-inputs). Comparing the
# two manifests still guards the contract: it catches accidental input
# drift between the disk and tar invocations (they are separate mkosi runs
# because mkosi emits one format per invocation).
compare_manifests() {
    local a="${OUTPUT_DIR}/manifest-disk.json" b="${OUTPUT_DIR}/manifest-tar.json"
    if [[ ! -f "${a}" || ! -f "${b}" ]]; then
        echo "warning: manifest pair incomplete (disk/tar); skipping cross-check" >&2
        echo "  (the same-tree argument then rests on identical build inputs)"
        return 0
    fi
    python3 - "${a}" "${b}" <<'EOF'
import json, sys
def pkgs(path):
    with open(path, encoding="utf-8") as fh:
        m = json.load(fh)
    items = m.get("packages", m.get("Packages", m)) if isinstance(m, dict) else m
    out = {}
    for p in items if isinstance(items, list) else []:
        if isinstance(p, dict):
            out[p.get("name", "?")] = p.get("version", "?")
        else:
            out[str(p)] = "?"
    return out
a, b = pkgs(sys.argv[1]), pkgs(sys.argv[2])
if a == b:
    print(f"manifests agree ({len(a)} packages): disk and tar share one tree")
    sys.exit(0)
only_a, only_b = sorted(set(a) - set(b)), sorted(set(b) - set(a))
diff = sorted(n for n in set(a) & set(b) if a[n] != b[n])
print("error: disk/tar manifests disagree — artifacts are NOT from one tree", file=sys.stderr)
for n in only_a: print(f"  disk-only: {n}={a[n]}", file=sys.stderr)
for n in only_b: print(f"  tar-only:  {n}={b[n]}", file=sys.stderr)
for n in diff: print(f"  version skew: {n} disk={a[n]} tar={b[n]}", file=sys.stderr)
sys.exit(1)
EOF
}

case "${FORMAT}" in
    disk) build_one disk ;;
    tar)  build_one tar ;;
    all)  build_one disk; build_one tar; compare_manifests ;;
esac

# mkosi v27 emits the tar image zstd-compressed (.tar.zst) and maintains an
# unversioned convenience symlink to it; the updater consumes a gzip
# tarball, so expand .tar.zst to .tar here and drop the now-redundant files.
# A plain .tar output (other mkosi versions) passes through untouched.
for z in "${OUTPUT_DIR}"/dxp4800-host_*.tar.zst; do
    [[ -e "${z}" ]] || continue
    if ! command -v zstd >/dev/null 2>&1; then
        echo "error: zstd is required to expand ${z##*/} to a plain tarball" >&2
        exit 1
    fi
    echo "==> expanding ${z##*/} to plain tar"
    zstd -dc "${z}" > "${z%.zst}" && rm -f "${z}"
done
# Distribution format is gzip (.tar.gz): the running host unpacks the
# tarball with gzip (present on every Debian host; zstd is NOT installed on
# the host and xz decompresses slowly, so neither is a migration-safe
# choice). Deterministic (-n: no timestamp/name) at max compression (-9);
# the plain .tar is removed so the .tar.gz is the single tested,
# checksummed and published payload (disk images stay uncompressed).
for t in "${OUTPUT_DIR}"/dxp4800-host_*.tar; do
    [[ -e "${t}" ]] || continue
    if ! command -v gzip >/dev/null 2>&1; then
        echo "error: gzip is required to compress ${t##*/} to a .tar.gz payload" >&2
        exit 1
    fi
    echo "==> compressing ${t##*/} to gzip tarball"
    gzip -9 -n "${t}"
done
# Drop mkosi's unversioned convenience symlink: after consolidating two
# formats it would dangle at (or ambiguously alias) one format's output.
# Release files are always versioned, so nothing references it.
if [[ -L "${OUTPUT_DIR}/dxp4800-host_${IMAGE_VERSION}" ]]; then
    rm -f "${OUTPUT_DIR}/dxp4800-host_${IMAGE_VERSION}"
fi

echo "==> artifacts in ${OUTPUT_DIR}:"
ls -l "${OUTPUT_DIR}"
