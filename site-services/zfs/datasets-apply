#!/usr/bin/env bash
# Idempotent dataset/zvol applicator for zfs/datasets.yaml.
#
# Usage: datasets-apply.sh [--datasets zfs/datasets.yaml] [--dry-run]
#
# Reads the declarative file (simple `key: value` / `- name:` subset — no
# YAML library needed; the host image has no python3) and converges each
# entry: filesystem datasets are created with -p when missing, zvols with
# `zfs create -V` when missing, then every declared property is converged
# with `zfs set`. NEVER destroys datasets. Unknown keys are a hard error
# (fail closed: a typo must never be silently ignored).
#
# The `snapshot:` flag is validated here, applied as snapdir
# (visible=true keeps Samba previous-versions working), and consumed by
# services/snapshot/snapshot.sh via zfs/snapshot-policy.yaml.
# Safe to re-run; --dry-run prints every zfs command without executing.
set -euo pipefail

USER_PERSIST="${DXP4800_USER_PERSIST:-/persist/user-persist}"
DATASETS_FILE="${DATASETS_FILE:-${USER_PERSIST}/datasets.yaml}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --datasets) DATASETS_FILE="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -f "${DATASETS_FILE}" ]] || { echo "error: datasets file not found: ${DATASETS_FILE}" >&2; exit 2; }

die() { echo "error: $*" >&2; exit 2; }

# Pool root convergence (alpha.8 way 3 premise): the root dataset mounts at
# /mnt/<pool> with canmount=on, so the skeleton dir the updater staged in
# the slot is the live mountpoint and every child lands inside writable
# ZFS. Converged BEFORE any child dataset is created (children cannot mount
# when the root cannot). Never destroys the root; only `zfs set` on drift
# (an interim canmount=off is turned back on here).
POOL_PRE="$(awk '$1 == "pool:" {print $2; exit}' "${DATASETS_FILE}")"
[[ -n "${POOL_PRE}" ]] || die "no 'pool:' declared in ${DATASETS_FILE}"
ROOT_MOUNT="/mnt/${POOL_PRE}"
echo "pool root: ${POOL_PRE} (mountpoint=${ROOT_MOUNT}, canmount=on)"
echo "  [dry-run] zfs get -H -o value mountpoint,canmount ${POOL_PRE}; zfs set mountpoint=${ROOT_MOUNT} canmount=on ${POOL_PRE} when drifted (converge; never destroys)"
echo "  [dry-run] zfs get -H -o value mounted ${POOL_PRE}; zfs mount ${POOL_PRE} when not mounted (the root must be live before children mount into it)"
if [[ "${DRY_RUN}" -eq 0 ]]; then
    if ! zfs list -H -o name "${POOL_PRE}" >/dev/null 2>&1; then
        die "pool '${POOL_PRE}' does not exist (create it with zfs/pool-create.sh first)"
    fi
    CUR_MOUNT="$(zfs get -H -o value mountpoint "${POOL_PRE}")"
    CUR_CANMOUNT="$(zfs get -H -o value canmount "${POOL_PRE}")"
    if [[ "${CUR_MOUNT}" != "${ROOT_MOUNT}" ]]; then
        echo "  setting mountpoint=${ROOT_MOUNT} on ${POOL_PRE} (was: ${CUR_MOUNT})"
        zfs set "mountpoint=${ROOT_MOUNT}" "${POOL_PRE}"
    fi
    if [[ "${CUR_CANMOUNT}" != "on" ]]; then
        echo "  setting canmount=on on ${POOL_PRE} (was: ${CUR_CANMOUNT})"
        zfs set canmount=on "${POOL_PRE}"
    fi
    # Root mount guarantee (alpha.9): converging mountpoint/canmount is not
    # enough — when the root itself is not MOUNTED, creating children fails
    # with "failed to create mountpoint: Read-only filesystem" (the slot's
    # skeleton dir is not the live mountpoint until the root mounts there).
    # Mount the root when needed, BEFORE any child dataset is created.
    CUR_MOUNTED="$(zfs get -H -o value mounted "${POOL_PRE}" 2>/dev/null || echo unknown)"
    if [[ "${CUR_MOUNTED}" == "yes" ]]; then
        echo "  root ${POOL_PRE} already mounted"
    elif [[ "${CUR_MOUNTED}" == "no" ]]; then
        echo "  mounting root ${POOL_PRE} (was not mounted)"
        zfs mount "${POOL_PRE}"
    else
        die "cannot read mounted state of '${POOL_PRE}' (got: '${CUR_MOUNTED}'; refusing to create children blind)"
    fi
fi

# Defaults (may be overridden by the `defaults:` block). Values follow the
# OS base design doc 4th edition: lz4, atime off, primarycache metadata,
# sync standard.
DEF_COMPRESSION="lz4"; DEF_XATTR="sa"; DEF_ACLTYPE="posixacl"; DEF_RELATIME="on"
DEF_ATIME="off"; DEF_PRIMARYCACHE="metadata"; DEF_SYNC="standard"
POOL=""

# Current entry state.
NAME=""; TYPE="filesystem"; MOUNTPOINT=""; COMPRESSION=""; XATTR=""
ACLTYPE=""; RELATIME=""; ATIME=""; PRIMARYCACHE=""; SYNC=""
QUOTA=""; VOLSIZE=""; VOLBLOCKSIZE=""
SNAPSHOT=""; PURPOSE=""
IN_DEFAULTS=0; HAVE_ENTRY=0

need_entry() {
    [[ "${HAVE_ENTRY}" -eq 1 ]] || die "key '${1}' outside of a '- name:' entry"
}

flush_dataset() {
    [[ "${HAVE_ENTRY}" -eq 1 ]] || return 0
    [[ -n "${NAME}" ]] || die "dataset entry without a name"
    [[ "${TYPE}" == filesystem || "${TYPE}" == zvol ]] \
        || die "dataset ${NAME}: unknown type '${TYPE}' (want filesystem|zvol)"
    [[ "${SNAPSHOT}" == true || "${SNAPSHOT}" == false ]] \
        || die "dataset ${NAME}: snapshot must be true|false, got '${SNAPSHOT:-<unset>}'"
    if [[ "${TYPE}" == zvol ]]; then
        # Filesystem-only keys must not be declared on a zvol at all (even
        # with a default-looking value): they would be silently ignored.
        for _k in MOUNTPOINT QUOTA XATTR ACLTYPE RELATIME ATIME PRIMARYCACHE; do
            [[ -z "${!_k}" ]] \
                || die "zvol ${NAME}: ${_k,,} does not apply to zvols"
        done
    fi
    [[ -n "${COMPRESSION}" ]] || COMPRESSION="${DEF_COMPRESSION}"
    [[ -n "${XATTR}" ]] || XATTR="${DEF_XATTR}"
    [[ -n "${ACLTYPE}" ]] || ACLTYPE="${DEF_ACLTYPE}"
    [[ -n "${RELATIME}" ]] || RELATIME="${DEF_RELATIME}"
    [[ -n "${ATIME}" ]] || ATIME="${DEF_ATIME}"
    [[ -n "${PRIMARYCACHE}" ]] || PRIMARYCACHE="${DEF_PRIMARYCACHE}"
    [[ -n "${SYNC}" ]] || SYNC="${DEF_SYNC}"

    echo "dataset: ${NAME} (type=${TYPE}, purpose=${PURPOSE:-unspecified})"
    if [[ "${TYPE}" == zvol ]]; then
        [[ -n "${VOLSIZE}" ]] || die "zvol ${NAME}: volsize is required"
        echo "  [dry-run] zfs list -H -o name ${NAME} || zfs create -V ${VOLSIZE} ${VOLBLOCKSIZE:+-b ${VOLBLOCKSIZE} }-o compression=${COMPRESSION} -o sync=${SYNC} ${NAME}"
        echo "  [dry-run] zfs set compression=${COMPRESSION} volsize=${VOLSIZE} sync=${SYNC} ${NAME} (converge)"
        if [[ "${DRY_RUN}" -eq 0 ]]; then
            if ! zfs list -H -o name "${NAME}" >/dev/null 2>&1; then
                echo "  creating zvol ${NAME} (-V ${VOLSIZE})"
                if [[ -n "${VOLBLOCKSIZE}" ]]; then
                    zfs create -V "${VOLSIZE}" -b "${VOLBLOCKSIZE}" \
                        -o "compression=${COMPRESSION}" -o "sync=${SYNC}" "${NAME}"
                else
                    zfs create -V "${VOLSIZE}" \
                        -o "compression=${COMPRESSION}" -o "sync=${SYNC}" "${NAME}"
                fi
            fi
            zfs set "compression=${COMPRESSION}" "volsize=${VOLSIZE}" "sync=${SYNC}" "${NAME}"
        fi
    else
        [[ -n "${MOUNTPOINT}" ]] || die "filesystem ${NAME}: mountpoint is required"
        [[ -z "${VOLSIZE}" && -z "${VOLBLOCKSIZE}" ]] \
            || die "filesystem ${NAME}: volsize/volblocksize apply to zvols only"
        if [[ "${SNAPSHOT}" == true ]]; then SNAPDIR="visible"; else SNAPDIR="hidden"; fi
        echo "  [dry-run] zfs list -H -o name ${NAME} || zfs create -p -o mountpoint=${MOUNTPOINT} -o compression=${COMPRESSION} -o xattr=${XATTR} -o acltype=${ACLTYPE} -o relatime=${RELATIME} -o atime=${ATIME} -o primarycache=${PRIMARYCACHE} -o sync=${SYNC} ${NAME}"
        [[ -z "${QUOTA}" ]] || echo "  [dry-run] zfs set quota=${QUOTA} ${NAME}"
        echo "  [dry-run] zfs set compression=${COMPRESSION} xattr=${XATTR} acltype=${ACLTYPE} relatime=${RELATIME} atime=${ATIME} primarycache=${PRIMARYCACHE} sync=${SYNC} snapdir=${SNAPDIR} mountpoint=${MOUNTPOINT} ${NAME} (converge)"
        if [[ "${DRY_RUN}" -eq 0 ]]; then
            if ! zfs list -H -o name "${NAME}" >/dev/null 2>&1; then
                echo "  creating ${NAME}"
                zfs create -p -o "mountpoint=${MOUNTPOINT}" \
                    -o "compression=${COMPRESSION}" -o "xattr=${XATTR}" \
                    -o "acltype=${ACLTYPE}" -o "relatime=${RELATIME}" \
                    -o "atime=${ATIME}" -o "primarycache=${PRIMARYCACHE}" \
                    -o "sync=${SYNC}" "${NAME}"
            fi
            [[ -z "${QUOTA}" ]] || zfs set "quota=${QUOTA}" "${NAME}"
            zfs set "compression=${COMPRESSION}" "xattr=${XATTR}" \
                "acltype=${ACLTYPE}" "relatime=${RELATIME}" \
                "atime=${ATIME}" "primarycache=${PRIMARYCACHE}" \
                "sync=${SYNC}" "snapdir=${SNAPDIR}" "mountpoint=${MOUNTPOINT}" "${NAME}"
        fi
    fi
    NAME=""; TYPE="filesystem"; MOUNTPOINT=""; COMPRESSION=""; XATTR=""
    ACLTYPE=""; RELATIME=""; ATIME=""; PRIMARYCACHE=""; SYNC=""
    QUOTA=""; VOLSIZE=""; VOLBLOCKSIZE=""
    SNAPSHOT=""; PURPOSE=""
    HAVE_ENTRY=0
}

while IFS= read -r line; do
    trimmed="$(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' <<< "${line}")"
    [[ "${trimmed}" == \#* || -z "${trimmed}" ]] && continue
    case "${trimmed}" in
        pool:*) POOL="$(awk '{print $2}' <<< "${trimmed}")"; IN_DEFAULTS=0 ;;
        defaults:*) IN_DEFAULTS=1 ;;
        datasets:*) IN_DEFAULTS=0 ;;
        "- name:"*)
            flush_dataset
            NAME="$(awk '{print $3}' <<< "${trimmed}")"
            HAVE_ENTRY=1; IN_DEFAULTS=0 ;;
        type:*) need_entry "type"; TYPE="$(awk '{print $2}' <<< "${trimmed}")" ;;
        mountpoint:*) need_entry "mountpoint"; MOUNTPOINT="$(awk '{print $2}' <<< "${trimmed}")" ;;
        compression:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_COMPRESSION="$(awk '{print $2}' <<< "${trimmed}")";
            else need_entry "compression"; COMPRESSION="$(awk '{print $2}' <<< "${trimmed}")"; fi ;;
        xattr:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_XATTR="$(awk '{print $2}' <<< "${trimmed}")";
            else need_entry "xattr"; XATTR="$(awk '{print $2}' <<< "${trimmed}")"; fi ;;
        acltype:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_ACLTYPE="$(awk '{print $2}' <<< "${trimmed}")";
            else need_entry "acltype"; ACLTYPE="$(awk '{print $2}' <<< "${trimmed}")"; fi ;;
        relatime:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_RELATIME="$(awk '{print $2}' <<< "${trimmed}" | tr -d '"')";
            else need_entry "relatime"; RELATIME="$(awk '{print $2}' <<< "${trimmed}" | tr -d '"')"; fi ;;
        atime:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_ATIME="$(awk '{print $2}' <<< "${trimmed}" | tr -d '"')";
            else need_entry "atime"; ATIME="$(awk '{print $2}' <<< "${trimmed}" | tr -d '"')"; fi ;;
        primarycache:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_PRIMARYCACHE="$(awk '{print $2}' <<< "${trimmed}")";
            else need_entry "primarycache"; PRIMARYCACHE="$(awk '{print $2}' <<< "${trimmed}")"; fi ;;
        sync:*)
            if [[ "${IN_DEFAULTS}" -eq 1 ]]; then DEF_SYNC="$(awk '{print $2}' <<< "${trimmed}")";
            else need_entry "sync"; SYNC="$(awk '{print $2}' <<< "${trimmed}")"; fi ;;
        quota:*) need_entry "quota"; QUOTA="$(awk '{print $2}' <<< "${trimmed}")" ;;
        volsize:*) need_entry "volsize"; VOLSIZE="$(awk '{print $2}' <<< "${trimmed}")" ;;
        volblocksize:*) need_entry "volblocksize"; VOLBLOCKSIZE="$(awk '{print $2}' <<< "${trimmed}")" ;;
        snapshot:*) need_entry "snapshot"; SNAPSHOT="$(awk '{print $2}' <<< "${trimmed}")" ;;
        purpose:*)
            need_entry "purpose"
            PURPOSE="${trimmed#purpose:}"
            PURPOSE="${PURPOSE#"${PURPOSE%%[![:space:]]*}"}"
            ;;
        *) die "unknown key in ${DATASETS_FILE}: '${trimmed}' (typo? update datasets-apply.sh schema first)" ;;
    esac
done < "${DATASETS_FILE}"
flush_dataset

[[ -n "${POOL}" ]] || die "no 'pool:' declared in ${DATASETS_FILE}"

echo ""
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "plan for pool '${POOL}': datasets/zvols above would be created-if-missing and converged (no destroys). No changes made."
else
    echo "datasets converged for pool '${POOL}'."
fi
