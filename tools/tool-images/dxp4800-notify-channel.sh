#!/usr/bin/env bash
# Contract-pinned notification channel plugin (one channel per image:
# gmail or line). Runs non-root with only its own read-only secret file
# mounted at /run/secrets/channel.env; there is NO environment override
# for credentials or endpoints. Exit codes: 0 sent, 1 transient failure
# (retry), 2 permanent/config failure (queue dead-letters critical poison),
# 3 monthly-quota hold (429 with a monthly-limit body: the core keeps the
# copy instead of dead-lettering it and escalates to mail).
set -euo pipefail

CHANNEL="${DXP4800_CHANNEL:-}"
SECRETS="/run/secrets/channel.env"
SUBJECT=""
BODY=""
MODE="send"

usage() {
    echo "usage: notify-channel --secrets FILE --subject S --body B | --version" >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --secrets) SECRETS="${2:?}"; shift 2 ;;
        --subject) SUBJECT="${2:-}"; shift 2 ;;
        --body) BODY="${2:-}"; shift 2 ;;
        --version) MODE="version"; shift ;;
        -h|--help) usage ;;
        *) usage ;;
    esac
done

case "${CHANNEL}" in
    gmail|line) : ;;
    *) echo "notify-channel: image has no baked DXP4800_CHANNEL (gmail|line); refusing" >&2; exit 2 ;;
esac

if [[ "${MODE}" == "version" ]]; then
    echo "SMOKE-OK notify-${CHANNEL} 0.1.0-p0"
    exit 0
fi

[[ -r "${SECRETS}" && -s "${SECRETS}" ]] \
    || { echo "notify-channel ${CHANNEL}: secret file ${SECRETS} missing/empty/unreadable" >&2; exit 2; }

# Strict KEY=VALUE parser (no source/eval, no env fallback).
declare -A CONF=()
while IFS= read -r line || [[ -n "${line}" ]]; do
    case "${line}" in ''|'#'*|';'*) continue ;; esac
    [[ "${line}" == *=* ]] || { echo "notify-channel ${CHANNEL}: malformed secret line" >&2; exit 2; }
    key="${line%%=*}"; val="${line#*=}"
    key="${key//[[:space:]]/}"
    case "${val}" in \"*\") val="${val:1:${#val}-2}" ;; \'*\') val="${val:1:${#val}-2}" ;; esac
    [[ "${key}" =~ ^[A-Z0-9_]+$ ]] || { echo "notify-channel ${CHANNEL}: bad secret key" >&2; exit 2; }
    case "${CHANNEL}:${key}" in
        gmail:LINE_*) echo "notify-channel gmail: foreign LINE credential in its secret file (refusing)"; exit 2 ;;
        line:GMAIL_*|line:REPORT_EMAIL_*) echo "notify-channel line: foreign Gmail credential in its secret file (refusing)"; exit 2 ;;
    esac
    CONF["${key}"]="${val}"
done <"${SECRETS}"

require_key() {
    local k="$1"
    [[ -n "${CONF[$k]:-}" ]] || { echo "notify-channel ${CHANNEL}: missing/empty ${k} in its secret file" >&2; exit 2; }
}
json_escape() {
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' \
        | awk 'BEGIN { ORS="" } { if (NR > 1) printf "\\n"; gsub(/\r/, "\\r"); gsub(/\t/, "\\t"); print }'
}

# HTTP status classification: 2xx sent; 4xx (except 408/429) permanent;
# 408/429/5xx/000/network transient (retry and keep the durable queue item).
# A 429 whose response body names the monthly quota is a hold (exit 3):
# the queue core keeps the copy (never dead-letters it) and escalates to
# mail instead. The response body is always recorded (truncated) so a
# rate limit can be told apart from the monthly quota.
classify_http() {
    local code="$1" resp_file="${2:-}"
    if [[ "${code}" =~ ^2[0-9][0-9]$ ]]; then return 0; fi
    if [[ "${code}" == "429" && -n "${resp_file}" && -f "${resp_file}" ]] && grep -qi 'monthly' "${resp_file}" 2>/dev/null; then
        return 3
    fi
    if [[ "${code}" =~ ^000$ || "${code}" == "408" || "${code}" == "429" ]]; then return 1; fi
    # Any 3xx is an endpoint/config misconfiguration (hardcoded API URLs must
    # never redirect); 4xx except 408/429 is a permanent credential/request
    # failure. Only 000/408/429/5xx/network remain transient retries.
    if [[ "${code}" =~ ^3[0-9][0-9]$ ]]; then return 2; fi
    if [[ "${code}" =~ ^4[0-9][0-9]$ ]]; then return 2; fi
    return 1
}

# Truncated response body for failure records (429 bodies tell the rate
# limit apart from the monthly quota).
resp_snippet() {
    head -c 500 "$1" 2>/dev/null | tr -d '\0' | head -c 500
}

RESP="$(mktemp /tmp/notify-channel-resp.XXXXXX)" || { echo "notify-channel: mktemp failed" >&2; exit 1; }
trap 'rm -f "${RESP}" "${RESP}.payload"' EXIT
http_post() { # $1=outfile; rest = curl args; prints status code
    local out="$1"; shift
    local code="000"
    code="$(curl -sS --max-time 30 -o "${out}" -w '%{http_code}' "$@" 2>/dev/null)" || code="000"
    printf '%s' "${code}"
}

if [[ "${CHANNEL}" == "gmail" ]]; then
    for k in REPORT_EMAIL_FROM REPORT_EMAIL_TO GMAIL_CLIENT_ID GMAIL_CLIENT_SECRET GMAIL_REFRESH_TOKEN; do require_key "$k"; done
    TOKEN_URL="${CONF[GMAIL_TOKEN_URL]:-https://oauth2.googleapis.com/token}"
    API_URL="${CONF[GMAIL_API_URL]:-https://gmail.googleapis.com/gmail/v1/users/me/messages/send}"
    code="$(http_post "${RESP}" -X POST "${TOKEN_URL}" \
        --data-urlencode "client_id=${CONF[GMAIL_CLIENT_ID]}" \
        --data-urlencode "client_secret=${CONF[GMAIL_CLIENT_SECRET]}" \
        --data-urlencode "refresh_token=${CONF[GMAIL_REFRESH_TOKEN]}" \
        --data-urlencode "grant_type=refresh_token")"
    set +e; classify_http "${code}" "${RESP}"; rc=$?; set -e
    if (( rc != 0 )); then
        echo "notify-channel gmail: token exchange failed (HTTP ${code}; class=${rc}; body: $(resp_snippet "${RESP}"))" >&2
        exit "${rc}"
    fi
    token="$(sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${RESP}" | head -n 1)"
    if [[ -z "${token}" ]]; then
        # 2xx without a token is a permanent credential/response problem.
        echo "notify-channel gmail: token response has no access_token (extract failed)" >&2
        exit 2
    fi
    subject="$(printf '%s' "${SUBJECT}" | tr -d '\r\n')"
    msg="$(printf 'From: %s\nTo: %s\nSubject: %s\nContent-Type: text/plain; charset="utf-8"\n\n%s\n' \
        "${CONF[REPORT_EMAIL_FROM]}" "${CONF[REPORT_EMAIL_TO]}" "${subject}" "${BODY}")"
    raw="$(printf '%s' "${msg}" | base64 -w0 | tr '+/' '-_' | tr -d '=')"
    printf '{"raw":"%s"}' "${raw}" > "${RESP}.payload"
    code="$(http_post "${RESP}" -X POST "${API_URL}" \
        -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
        --data-binary "@${RESP}.payload")"
    set +e; classify_http "${code}" "${RESP}"; rc=$?; set -e
    if (( rc != 0 )); then
        echo "notify-channel gmail: send failed (HTTP ${code}; class=${rc}; body: $(resp_snippet "${RESP}"))" >&2
        exit "${rc}"
    fi
    echo '{"ack":true,"channel":"gmail"}'
    exit 0
fi

for k in LINE_CHANNEL_TOKEN LINE_NOTIFY_ID; do require_key "$k"; done
URL="${CONF[LINE_PUSH_URL]:-https://api.line.me/v2/bot/message/push}"
text="${SUBJECT}
${BODY}"
text="${text:0:4000}"
escaped="$(printf '%s' "${text}" | json_escape)"
printf '{"to":"%s","messages":[{"type":"text","text":"%s"}]}' "${CONF[LINE_NOTIFY_ID]}" "${escaped}" > "${RESP}.payload"
code="$(http_post "${RESP}" -X POST "${URL}" \
    -H "Authorization: Bearer ${CONF[LINE_CHANNEL_TOKEN]}" \
    -H 'Content-Type: application/json' --data-binary "@${RESP}.payload")"
set +e; classify_http "${code}" "${RESP}"; rc=$?; set -e
if (( rc == 3 )); then
    echo "notify-channel line: monthly quota reached (HTTP 429; holding, never dropping; body: $(resp_snippet "${RESP}"))" >&2
    exit 3
fi
if (( rc != 0 )); then
    echo "notify-channel line: send failed (HTTP ${code}; class=${rc}; body: $(resp_snippet "${RESP}"))" >&2
    exit "${rc}"
fi
echo '{"ack":true,"channel":"line"}'
