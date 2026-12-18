#!/usr/bin/env bash
# Functional test for updater/provision-admin.sh + the sshd Match design.
#
# Usage: provision-admin-test.sh   (exit 0 iff everything passes)
#
# Builds a fake slot root (passwd/group/shadow + the skeleton sshd
# drop-ins), provisions a dummy admin user, and asserts:
#   - passwd entry: UID in the normal-user range, shell /bin/bash, home made
#   - shadow locked (key-only), re-running converges (idempotent)
#   - sshd drop-in holds ONLY the Match block; sudoers holds the NOPASSWD
#     line with mode 440; neither leaks posture directives
#   - authorized_keys.d is owned by the provisioned user (mode 755, key
#     644): on hardware, root ownership was refused by sshd StrictModes
#     ("bad ownership or modes") while user ownership was accepted.
#   - with a real sshd (hard requirement, like shellcheck): the provisioned
#     drop-in parses in Debian layout (Include + active tail directives) —
#     admin resolves to the staged key file while PasswordAuthentication no
#     still applies GLOBALLY (proves the Match does not swallow posture)
#   - with a live sshd + real ssh login (hard requirement): key auth as the
#     provisioned user succeeds against a fixture sshd that Includes the
#     provisioned drop-in, while a wrong key is refused. sshd -T alone did
#     NOT catch the ownership regression, so the login is the real proof.
#   - update.sh rejects --admin-user without --ssh-key
#
# Needs: passwd tools (useradd/usermod), openssh-server (sshd), an ssh
# client, and root or passwordless sudo: provisioning chowns fixture files
# to the admin uid (like a real deploy, which always runs as root) and the
# live-sshd section bind-mounts the fixture key tree at /etc/dxp4800.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PASS=0; FAIL=0
ok()   { echo "ok   - $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $*"; FAIL=$((FAIL+1)); }

command -v sshd >/dev/null || { echo "FAIL - sshd missing (package openssh-server)"; exit 1; }
command -v ssh >/dev/null || { echo "FAIL - ssh client missing (package openssh-client)"; exit 1; }
command -v useradd >/dev/null || { echo "FAIL - useradd missing (package passwd)"; exit 1; }

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null || { echo "FAIL - need root or sudo for the ownership/sshd sections"; exit 1; }
    SUDO=(sudo)
fi

FAKE="$(mktemp -d)"
BIND_MOUNTED=""; TEST_SSHD_PID=""; TEMP_USER=""
cleanup() {
    if [[ -n "${TEST_SSHD_PID}" ]] && kill -0 "${TEST_SSHD_PID}" 2>/dev/null; then
        "${SUDO[@]}" kill "${TEST_SSHD_PID}" 2>/dev/null || true
    fi
    if [[ "${BIND_MOUNTED}" == "yes" ]]; then
        "${SUDO[@]}" umount /etc/dxp4800 2>/dev/null || true
    fi
    if [[ -n "${TEMP_USER}" ]]; then
        "${SUDO[@]}" userdel -r "${TEMP_USER}" 2>/dev/null || true
    fi
    # Fixture trees may hold root-owned files (sudo provisioning, key dirs
    # with 644/440 modes): remove privileged so the temp dirs never leak.
    "${SUDO[@]}" rm -rf "${FAKE}" 2>/dev/null || rm -rf "${FAKE}" || true
    if [[ -n "${AUTHBASE:-}" ]]; then
        "${SUDO[@]}" rm -rf "${AUTHBASE}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

SLOT="${FAKE}/slot"
mkdir -p "${SLOT}/etc/ssh/sshd_config.d" "${SLOT}/etc/sudoers.d" "${SLOT}/etc/skel" "${SLOT}/home"
cat > "${SLOT}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF
cat > "${SLOT}/etc/group" <<'EOF'
root:x:0:
nogroup:x:65534:
EOF
cat > "${SLOT}/etc/shadow" <<'EOF'
root:*:20000:0:99999:7:::
nobody:*:20000:0:99999:7:::
EOF
chmod 640 "${SLOT}/etc/shadow"
cp builder/mkosi.skeleton/etc/ssh/sshd_config.d/10-persist-hostkeys.conf \
   builder/mkosi.skeleton/etc/ssh/sshd_config.d/99-dxp4800.conf \
   "${SLOT}/etc/ssh/sshd_config.d/"
# PQC KEX drop-in: include when the local test sshd understands mlkem
# (OpenSSH >= 9.9). CI's Ubuntu 24.04 fixture is 9.6p1 (sntrup only); the
# shipped Debian trixie image is 10.0p1, whose QEMU guest test asserts the
# effective KexAlgorithms and connects/refuses accordingly.
HAVE_MLKEM=0
_LOCAL_KEX="$(ssh -Q kex 2>/dev/null || true)"
if grep -qx 'mlkem768x25519-sha256' <<<"${_LOCAL_KEX}"; then
    HAVE_MLKEM=1
    cp builder/mkosi.skeleton/etc/ssh/sshd_config.d/20-kex-pqc.conf \
       "${SLOT}/etc/ssh/sshd_config.d/"
fi

KEY="${FAKE}/admin.pub"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDUMMY-KEY-DO-NOT-USE" > "${KEY}"

echo "== provision =="
# Real deploys run as root; the chown inside provision-admin.sh needs it
# too, so the fixture is provisioned privileged (then handed back to the
# invoking user for the content asserts below).
if "${SUDO[@]}" ./updater/provision-admin.sh --root "${SLOT}" --user admin --ssh-key "${KEY}"; then
    ok "provision-admin runs on a fake slot root"
else
    bad "provision-admin runs on a fake slot root"
fi

# Ownership first (root-owned tree), then hand the fixture back so the
# content asserts below need no privileges.
AKD="${SLOT}/etc/dxp4800/authorized_keys.d"
ADMIN_UID="$(awk -F: '$1 == "admin" {print $3}' "${SLOT}/etc/passwd")"
if [[ "$(stat -c %u "${AKD}")" == "${ADMIN_UID}" ]]; then
    ok "authorized_keys.d owned by the admin uid (${ADMIN_UID})"
else
    bad "authorized_keys.d owned by '$(stat -c %U:%u "${AKD}")', want uid ${ADMIN_UID}"
fi
if [[ "$(stat -c %a "${AKD}")" == "755" ]]; then
    ok "authorized_keys.d mode is 755"
else
    bad "authorized_keys.d mode is $(stat -c %a "${AKD}")"
fi
if [[ "$(stat -c %a "${AKD}/admin.pub")" == "644" ]]; then
    ok "admin.pub mode is 644"
else
    bad "admin.pub mode is $(stat -c %a "${AKD}/admin.pub")"
fi
"${SUDO[@]}" chown -R "$(id -u):$(id -g)" "${SLOT}"

UID_GOT="$(awk -F: '$1 == "admin" {print $3}' "${SLOT}/etc/passwd")"
SHELL_GOT="$(awk -F: '$1 == "admin" {print $7}' "${SLOT}/etc/passwd")"
if [[ "${UID_GOT}" -ge 1000 ]]; then
    ok "admin uid ${UID_GOT} is in the normal-user range"
else
    bad "admin uid ${UID_GOT} is not in the normal-user range"
fi
if [[ "${SHELL_GOT}" == "/bin/bash" ]]; then
    ok "admin shell is /bin/bash"
else
    bad "admin shell is '${SHELL_GOT}', want /bin/bash"
fi
if [[ -d "${SLOT}/home/admin" ]]; then
    ok "admin home directory created"
else
    bad "admin home directory created"
fi
SHADOW_FIELD="$(awk -F: '$1 == "admin" {print $2}' "${SLOT}/etc/shadow")"
if [[ "${SHADOW_FIELD}" == "!"* || "${SHADOW_FIELD}" == "*" ]]; then
    ok "admin password is locked (key-only: '${SHADOW_FIELD}')"
else
    bad "admin password is not locked: '${SHADOW_FIELD}'"
fi

DROPIN="${SLOT}/etc/ssh/sshd_config.d/50-site-admin.conf"
SUDOERS="${SLOT}/etc/sudoers.d/50-site-admin"
if grep -qx 'Match User admin' "${DROPIN}" \
    && grep -qx '    AuthorizedKeysFile /etc/dxp4800/authorized_keys.d/admin.pub' "${DROPIN}" \
    && [[ "$(grep -c . "${DROPIN}")" -ge 2 ]]; then
    ok "sshd drop-in maps admin to the staged key"
else
    bad "sshd drop-in maps admin to the staged key"
fi
if grep -qE 'PasswordAuthentication|PermitRootLogin' "${DROPIN}" "${SUDOERS}"; then
    bad "provisioned files leak posture directives"
else
    ok "provisioned files leak no posture directives"
fi
if grep -qx 'admin ALL=(ALL) NOPASSWD:ALL' "${SUDOERS}"; then
    ok "sudoers holds the NOPASSWD line"
else
    bad "sudoers holds the NOPASSWD line"
fi
if [[ "$(stat -c %a "${SUDOERS}")" == "440" ]]; then
    ok "sudoers mode is 440"
else
    bad "sudoers mode is 440"
fi
if command -v visudo >/dev/null 2>&1; then
    if visudo -c -q -f "${SUDOERS}"; then
        ok "visudo accepts the sudoers drop-in"
    else
        bad "visudo accepts the sudoers drop-in"
    fi
else
    echo "skip - visudo not installed (structural asserts above still hold)"
fi

echo "== idempotency =="
if "${SUDO[@]}" ./updater/provision-admin.sh --root "${SLOT}" --user admin --ssh-key "${KEY}" >/dev/null; then
    ok "re-provisioning converges"
else
    bad "re-provisioning converges"
fi
"${SUDO[@]}" chown -R "$(id -u):$(id -g)" "${SLOT}"
if [[ "$(grep -c '^admin:' "${SLOT}/etc/passwd")" -eq 1 ]]; then
    ok "no duplicate passwd entry after re-run"
else
    bad "no duplicate passwd entry after re-run"
fi

echo "== negatives =="
if "${SUDO[@]}" ./updater/provision-admin.sh --root "${SLOT}" --user root --ssh-key "${KEY}" >/dev/null 2>&1; then
    bad "provision-admin refuses the system account root"
else
    ok "provision-admin refuses the system account root"
fi
if "${SUDO[@]}" ./updater/provision-admin.sh --root "${SLOT}" --user 'bad;name' --ssh-key "${KEY}" >/dev/null 2>&1; then
    bad "provision-admin refuses invalid usernames"
else
    ok "provision-admin refuses invalid usernames"
fi
if ./updater/update.sh --slot a --image /tmp/nonexistent.tar --admin-user admin --dry-run >/dev/null 2>&1; then
    bad "update.sh rejects --admin-user without --ssh-key"
else
    ok "update.sh rejects --admin-user without --ssh-key"
fi

echo "== sshd -T scoping (Debian layout) =="
MAIN="${FAKE}/sshd_config"
{
    echo "Include ${SLOT}/etc/ssh/sshd_config.d/*.conf"
    # Active tail of the stock Debian/Ubuntu sshd_config (sits AFTER the
    # Include line): the layout that must keep working with our Match.
    echo "KbdInteractiveAuthentication no"
    echo "UsePAM yes"
    echo "X11Forwarding yes"
    echo "PrintMotd no"
    echo "AcceptEnv LANG LC_*"
    echo "Subsystem sftp /usr/lib/openssh/sftp-server"
    echo "HostKey ${FAKE}/hostkey"
} > "${MAIN}"
ssh-keygen -t ed25519 -N "" -f "${FAKE}/hostkey" -q
if sshd -t -f "${MAIN}"; then
    ok "sshd -t accepts the provisioned drop-in set"
else
    bad "sshd -t accepts the provisioned drop-in set"
fi
ADMIN_AUTH="$(sshd -T -f "${MAIN}" -C user=admin,host=x,addr=127.0.0.1 2>/dev/null | awk '/^authorizedkeysfile/ {print $2}')"
BOB_AUTH="$(sshd -T -f "${MAIN}" -C user=bob,host=x,addr=127.0.0.1 2>/dev/null | awk '/^authorizedkeysfile/ {print $2}')"
if [[ "${ADMIN_AUTH}" == "/etc/dxp4800/authorized_keys.d/admin.pub" ]]; then
    ok "admin resolves to the staged key file"
else
    bad "admin resolves to '${ADMIN_AUTH}'"
fi
# Default lookup (Debian: two entries, Ubuntu: one) — the point is that a
# non-mapped user is NOT redirected to the staged key file.
if [[ "${BOB_AUTH}" == ".ssh/authorized_keys"* && "${BOB_AUTH}" != *"admin.pub"* ]]; then
    ok "other users keep the default key lookup"
else
    bad "other users resolve to '${BOB_AUTH}'"
fi
for u in admin bob; do
    # NOTE: no `sshd -T | grep -q` pipe here: grep -q quits on first match,
    # sshd then dies of SIGPIPE, and pipefail would flake the verdict.
    sshd -T -f "${MAIN}" -C user="${u}",host=x,addr=127.0.0.1 > "${FAKE}/T-${u}.out" 2>/dev/null
    if grep -qx 'passwordauthentication no' "${FAKE}/T-${u}.out"; then
        ok "PasswordAuthentication stays no for ${u}"
    else
        bad "PasswordAuthentication stays no for ${u}"
    fi
done

if [[ "${HAVE_MLKEM}" == "1" ]]; then
    KEX_GOT="$(sshd -T -f "${MAIN}" -C user=admin,host=x,addr=127.0.0.1 2>/dev/null | awk '/^kexalgorithms / {print $2}')"
    if [[ "${KEX_GOT}" == "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" ]]; then
        ok "sshd -T kexalgorithms is PQC-only (mlkem + sntrup)"
    else
        bad "sshd -T kexalgorithms is '${KEX_GOT}' (want mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com)"
    fi
else
    echo "note - local fixture sshd lacks mlkem768 support (CI Ubuntu 24.04 9.6p1); production Debian trixie 10.0p1 PQC proof runs in QEMU guest"
fi

echo "== live sshd key-auth (StrictModes proof) =="
# sshd -T only parses; the hardware regression (bad ownership/modes) passed
# parsing. This section boots a real fixture sshd and logs into it.
#
# The fixture lives under /run (root-owned, never group/world-writable),
# NOT under /tmp: sshd StrictModes checks every component of the resolved
# key path, and /tmp is mode 1777, so a /tmp fixture would be refused for
# the wrong reason and mask the real verdict.
AUTHBASE="/run/dxptest-auth-$$"
"${SUDO[@]}" mkdir -p "${AUTHBASE}"
"${SUDO[@]}" chown "$(id -u):$(id -g)" "${AUTHBASE}"
# Always test as a throwaway user, never as the invoking account: that
# account may itself be password-locked (CI's `runner` is), which sshd
# refuses even for key auth when UsePAM is off. The temp account gets `*`
# (password login impossible, account not locked) so only the key matters.
TESTU="dxptest$$"
"${SUDO[@]}" useradd -m -s /bin/bash -U "${TESTU}"
TEMP_USER="${TESTU}"
"${SUDO[@]}" usermod -p '*' "${TESTU}"
TESTU_UID="$(id -u "${TESTU}")"; TESTU_GID="$(id -g "${TESTU}")"
SLOT2="${AUTHBASE}/slot2"
mkdir -p "${SLOT2}/etc/ssh/sshd_config.d" "${SLOT2}/etc/sudoers.d" "${SLOT2}/home/${TESTU}"
cat > "${SLOT2}/etc/passwd" <<EOF
root:x:0:0:root:/root:/bin/bash
${TESTU}:x:${TESTU_UID}:${TESTU_GID}::${SLOT2}/home/${TESTU}:/bin/bash
EOF
cat > "${SLOT2}/etc/group" <<EOF
root:x:0:
${TESTU}:x:${TESTU_GID}:
EOF
cat > "${SLOT2}/etc/shadow" <<EOF
root:*:20000:0:99999:7:::
${TESTU}:!:20000:0:99999:7:::
EOF
cp builder/mkosi.skeleton/etc/ssh/sshd_config.d/10-persist-hostkeys.conf \
   builder/mkosi.skeleton/etc/ssh/sshd_config.d/99-dxp4800.conf \
   "${SLOT2}/etc/ssh/sshd_config.d/"
if [[ "${HAVE_MLKEM}" == "1" ]]; then
    cp builder/mkosi.skeleton/etc/ssh/sshd_config.d/20-kex-pqc.conf \
       "${SLOT2}/etc/ssh/sshd_config.d/"
fi
ssh-keygen -t ed25519 -N "" -f "${FAKE}/authkey" -q
if "${SUDO[@]}" ./updater/provision-admin.sh --root "${SLOT2}" --user "${TESTU}" --ssh-key "${FAKE}/authkey.pub"; then
    ok "provision-admin converges for the live-auth user ${TESTU}"
else
    bad "provision-admin converges for the live-auth user ${TESTU}"
fi
AKD2_UID="$("${SUDO[@]}" stat -c %u "${SLOT2}/etc/dxp4800/authorized_keys.d")"
if [[ "${AKD2_UID}" == "${TESTU_UID}" ]]; then
    ok "live fixture key tree owned by ${TESTU} (uid ${TESTU_UID})"
else
    bad "live fixture key tree uid ${AKD2_UID}, want ${TESTU_UID}"
fi
# The Match path is absolute (/etc/dxp4800/...): expose the fixture tree
# there with a bind mount. Parents stay root-owned (as on hardware); only
# the leaf is user-owned — exactly the layout StrictModes must accept.
if [[ -e /etc/dxp4800 && -n "$(ls -A /etc/dxp4800 2>/dev/null)" ]]; then
    bad "refusing: host /etc/dxp4800 already exists and is non-empty"
else
    "${SUDO[@]}" mkdir -p /etc/dxp4800
    "${SUDO[@]}" chown root:root "${SLOT2}/etc/dxp4800"
    "${SUDO[@]}" mount --bind "${SLOT2}/etc/dxp4800" /etc/dxp4800 \
        || { echo "FAIL - cannot bind-mount fixture at /etc/dxp4800 (needs mount privileges)" >&2; exit 1; }
    BIND_MOUNTED="yes"
    ok "fixture key tree bind-mounted at /etc/dxp4800"
fi
"${SUDO[@]}" mkdir -p /run/sshd
ssh-keygen -t ed25519 -N "" -f "${FAKE}/ssh_host_key" -q
TESTCFG="${FAKE}/test-sshd.conf"
STARTED_PORT=""
for PORT in 2223 2224 2225 2226 2227 2228 2229 2230 2231 2232; do
    cat > "${TESTCFG}" <<EOF
Port ${PORT}
ListenAddress 127.0.0.1
HostKey ${FAKE}/ssh_host_key
PidFile ${FAKE}/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
Include ${SLOT2}/etc/ssh/sshd_config.d/*.conf
EOF
    rm -f "${FAKE}/sshd.pid"
    if "${SUDO[@]}" /usr/sbin/sshd -f "${TESTCFG}" -E "${FAKE}/sshd.log" 2>/dev/null; then
        sleep 1
        if [[ -f "${FAKE}/sshd.pid" ]] && "${SUDO[@]}" kill -0 "$(cat "${FAKE}/sshd.pid")" 2>/dev/null; then
            STARTED_PORT="${PORT}"
            TEST_SSHD_PID="$(cat "${FAKE}/sshd.pid")"
            break
        fi
    fi
done
if [[ -n "${STARTED_PORT}" ]]; then
    ok "fixture sshd started on 127.0.0.1:${STARTED_PORT}"
else
    bad "fixture sshd started (see ${FAKE}/sshd.log)"
fi
if [[ -n "${STARTED_PORT}" ]]; then
    # Capture-then-grep (never `ssh | grep -q`: grep -q quitting early can
    # SIGPIPE the producer under pipefail and flake the verdict).
    SSH_PROBE="$(ssh -i "${FAKE}/authkey" -p "${STARTED_PORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "${TESTU}@127.0.0.1" "echo SSH_AUTH_OK" 2>"${FAKE}/ssh.out" || true)"
    if grep -qx 'SSH_AUTH_OK' <<< "${SSH_PROBE}"; then
        ok "key login as ${TESTU} succeeds against fixture sshd"
    else
        bad "key login as ${TESTU} succeeds against fixture sshd"
        tail -n 5 "${FAKE}/ssh.out" || true
        echo "--- fixture sshd log tail ---"
        "${SUDO[@]}" cat "${FAKE}/sshd.log" 2>/dev/null | tail -n 15 || true
        echo "-----------------------------"
    fi
    ssh-keygen -t ed25519 -N "" -f "${FAKE}/wrongkey" -q
    if ssh -i "${FAKE}/wrongkey" -p "${STARTED_PORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "${TESTU}@127.0.0.1" true 2>/dev/null; then
        bad "fixture sshd refuses a wrong key"
    else
        ok "fixture sshd refuses a wrong key"
    fi
fi

echo ""
echo "provision-admin test: ${PASS} passed, ${FAIL} failed"
[[ "${FAIL}" -eq 0 ]]
