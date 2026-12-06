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
#   - with a real sshd (hard requirement, like shellcheck): the provisioned
#     drop-in parses in Debian layout (Include + active tail directives) —
#     admin resolves to the staged key file while PasswordAuthentication no
#     still applies GLOBALLY (proves the Match does not swallow posture)
#   - update.sh rejects --admin-user without --ssh-key
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PASS=0; FAIL=0
ok()   { echo "ok   - $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $*"; FAIL=$((FAIL+1)); }

command -v useradd >/dev/null || { echo "FAIL - useradd missing (package passwd)"; exit 1; }
command -v sshd >/dev/null || { echo "FAIL - sshd missing (package openssh-server)"; exit 1; }

FAKE="$(mktemp -d)"
trap 'rm -rf "${FAKE}"' EXIT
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

KEY="${FAKE}/admin.pub"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDUMMY-KEY-DO-NOT-USE" > "${KEY}"

echo "== provision =="
if ./updater/provision-admin.sh --root "${SLOT}" --user admin --ssh-key "${KEY}"; then
    ok "provision-admin runs on a fake slot root"
else
    bad "provision-admin runs on a fake slot root"
fi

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
if ./updater/provision-admin.sh --root "${SLOT}" --user admin --ssh-key "${KEY}" >/dev/null; then
    ok "re-provisioning converges"
else
    bad "re-provisioning converges"
fi
if [[ "$(grep -c '^admin:' "${SLOT}/etc/passwd")" -eq 1 ]]; then
    ok "no duplicate passwd entry after re-run"
else
    bad "no duplicate passwd entry after re-run"
fi

echo "== negatives =="
if ./updater/provision-admin.sh --root "${SLOT}" --user root --ssh-key "${KEY}" >/dev/null 2>&1; then
    bad "provision-admin refuses the system account root"
else
    ok "provision-admin refuses the system account root"
fi
if ./updater/provision-admin.sh --root "${SLOT}" --user 'bad;name' --ssh-key "${KEY}" >/dev/null 2>&1; then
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

echo ""
echo "provision-admin test: ${PASS} passed, ${FAIL} failed"
[[ "${FAIL}" -eq 0 ]]
