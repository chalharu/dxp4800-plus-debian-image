//! Ready-probe scripting and in-process probe runner (split from lifecycle).

use super::*;

fn probe_timeout() -> Duration {
    if allow_env()
        && let Ok(s) = std::env::var("DXP4800_PROBE_TIMEOUT_SECS")
        && let Ok(v) = s.parse::<u64>()
    {
        return Duration::from_secs(v.max(1));
    }
    Duration::from_secs(120)
}

/// `{host}` rendering contract (alpha.16.11 field fix): the caller — not
/// this renderer — selects the target, and the two probe phases use
/// different ones by meaning. The direct probe (pre-DNAT) renders the NEW
/// generation container IP for bridge apps (host-network apps have no
/// container IP and probe the LAN entry instead): it proves the newcomer
/// serves before any traffic moves, independent of the DNAT state. The
/// entry probe (post-commit) renders the LAN entry address and proves the
/// committed production DNAT end to end; the entry table carries the LAN
/// DNAT in the output chain too, so the host's own connection actually
/// traverses it (prerouting never sees host-originated packets — probing
/// the LAN address from the host without output DNAT refuses even when
/// committed, the nas102 16.11 shape). Rendering a LAN address into a
/// direct probe, or a container IP into an entry probe, inverts the
/// cutover meaning and must fail review.
pub fn render_probe_script(
    contract: &Value,
    params: &BTreeMap<String, Value>,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<String, String> {
    let template = contract
        .pointer("/entry/probe/command")
        .or_else(|| contract.pointer("/probe/command"))
        .and_then(Value::as_str);
    if let Some(t) = template {
        // Substitute only real placeholders, never shell parameter forms
        // such as `${param}` (a naive replace would rewrite `$name.domain`).
        let mut out = String::with_capacity(t.len());
        let chars: Vec<char> = t.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '{'
                && (i == 0 || chars[i - 1] != '$')
                && let Some(rel) = chars[i + 1..].iter().position(|c| *c == '}')
            {
                let key: String = chars[i + 1..i + 1 + rel].iter().collect();
                let replacement = if key == "host" {
                    Some(target.to_string())
                } else if key == "port" {
                    Some(port.to_string())
                } else {
                    params.get(&key).map(crate::generate::py_scalar_str)
                };
                if let Some(r) = replacement {
                    out.push_str(&r);
                    i = i + rel + 2;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        Ok(out)
    } else {
        match probe_kind {
            "tcp" | "" => Ok(format!(
                "timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'"
            )),
            other => Err(format!("unknown probe kind {other:?}")),
        }
    }
}

/// Declared probe execution environment (alpha.16.10 field review):
/// `container` (default) runs the rendered script inside the app
/// container via `podman exec sh -c`; `host` runs the identical script
/// on the NAS host via `sh -c`. Distroless images (no sh at all) must
/// use `host`. Anything else fails loud at plan time, never silently.
pub fn probe_location(contract: &Value) -> Result<String, String> {
    let loc = contract
        .pointer("/entry/probe/location")
        .or_else(|| contract.pointer("/probe/location"))
        .and_then(Value::as_str)
        .unwrap_or("container");
    match loc {
        "container" | "host" => Ok(loc.to_string()),
        other => Err(format!(
            "probe location {other:?} is not 'host' or 'container'; refusing an unverified execution environment"
        )),
    }
}

fn host_sh() -> String {
    env_or("DXP4800_SH_BIN", "sh")
}

/// Run one rendered probe script on the NAS host (the `host` location).
/// The script is the contract's own command with `{host}`/`{port}` and
/// every `{param}` already rendered to host paths by
/// [`render_probe_script`]; stdout/stderr discipline matches the
/// container path below (stderr is the diagnosis, never dropped).
pub fn run_host_probe_script(script: &str) -> Result<(), String> {
    let out = std::process::Command::new(host_sh())
        .args(["-c", script])
        .output()
        .map_err(|e| format!("host probe exec failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .chars()
        .take(2000)
        .collect::<String>();
        Err(format!("ready probe (host) failed: {detail}"))
    }
}

fn probe_once_in(
    podman: &str,
    container: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<(), String> {
    let script = render_probe_script(&plan.contract, &plan.params, target, port, probe_kind)?;
    // An undeclared/unknown location never falls back to a guess: the
    // typo fails the probe loud instead of executing in the wrong place.
    let location = probe_location(&plan.contract).map_err(|e| format!("app {}: {e}", plan.name))?;
    if location == "host" {
        return run_host_probe_script(&script);
    }
    let out = std::process::Command::new(podman)
        .args(["exec", container, "sh", "-c", &script])
        .output()
        .map_err(|e| format!("probe exec failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(2000)
            .collect::<String>();
        Err(format!("ready probe {probe_kind} failed: {detail}"))
    }
}

/// Best-effort `podman logs --tail` readback: `Some(tail)` only when the
/// daemon answered with non-empty output. A failed invocation's stderr is
/// returned alongside (never silently dropped): the daemon's own reason
/// (e.g. `no such container`) is what distinguishes "died with no output"
/// from "already reaped".
fn capture_container_log_tail(podman: &str, container: &str) -> (Option<String>, Option<String>) {
    match std::process::Command::new(podman)
        .args(["logs", "--tail", "20", container])
        .output()
    {
        Ok(out) if out.status.success() => {
            let both = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let tail: String = both
                .trim()
                .chars()
                .rev()
                .take(2000)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if tail.is_empty() {
                (None, None)
            } else {
                (Some(tail), None)
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect::<String>();
            (
                None,
                Some(if err.is_empty() {
                    "(empty stderr)".to_string()
                } else {
                    err
                }),
            )
        }
        Err(e) => (None, Some(format!("unavailable: {e}"))),
    }
}

/// Best-effort container readback appended to a failed ready/entry probe:
/// a bare `no such container` (or an empty probe stderr) never says WHY
/// the container is gone — the ctdb startup refusal, a fence suicide, or
/// a crash-loop tail is what the next converge needs. Never fails: any
/// interrogation error is reported inline instead of replacing the probe
/// error.
fn container_exit_context(podman: &str, container: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    match std::process::Command::new(podman)
        .args([
            "inspect",
            "--format",
            "{{.State.Status}} exit={{.State.ExitCode}} err={{.State.Error}}",
            container,
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            parts.push(format!(
                "container state: {}",
                if state.is_empty() {
                    "(empty inspect output)"
                } else {
                    &state
                }
            ));
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect::<String>();
            parts.push(format!(
                "container inspect failed: {}",
                if err.is_empty() {
                    "(empty stderr)"
                } else {
                    &err
                }
            ));
        }
        Err(e) => parts.push(format!("container inspect unavailable: {e}")),
    }
    match capture_container_log_tail(podman, container) {
        (Some(tail), _) => parts.push(format!("container log tail: {tail}")),
        (None, Some(reason)) => parts.push(format!(
            "container log tail unavailable (logs failed: {reason})"
        )),
        (None, None) => parts.push("container log tail: (empty)".to_string()),
    }
    parts.join("; ")
}

pub(crate) fn probe_app_in(
    podman: &str,
    container: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    kind: &str,
) -> Result<(), String> {
    let deadline = Instant::now() + probe_timeout();
    let mut last;
    // alpha.16.10: capture a failing probe's log tail immediately. An
    // instantly-dying container may be gone by the deadline (reaped long
    // before the 120s timeout), leaving only "log tail unavailable" with
    // no hint of WHY it died — a bundle-missing death was untraceable in
    // the field for exactly this reason. The pre-removal tail survives in
    // the deadline error below.
    //
    // NAS-45: capture on EVERY failure, not just the first. A container
    // that dies after the first probe failure (or whose first capture
    // raced the death) left no tail in the receipt — the deadline-time
    // readback alone found an already-reaped container. A capture failure
    // is itself loud (count plus the last daemon reason), never a silent
    // skip: "no tail" and "capture broken" must read differently.
    let mut early_tail: Option<String> = None;
    let mut tail_failures: u64 = 0;
    let mut last_tail_error: Option<String> = None;
    loop {
        match probe_once_in(podman, container, plan, target, port, kind) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = e;
                match capture_container_log_tail(podman, container) {
                    (Some(tail), _) => early_tail = Some(tail),
                    // Empty output is not a capture failure (the container
                    // simply logged nothing); only a failed `logs` call is
                    // loud-worthy, with the daemon's own reason kept.
                    (None, Some(reason)) => {
                        tail_failures += 1;
                        last_tail_error = Some(reason);
                    }
                    (None, None) => {}
                }
            }
        }
        if Instant::now() >= deadline {
            let mut context = container_exit_context(podman, container);
            if let Some(tail) = early_tail
                && !context.contains("container log tail: ")
            {
                context.push_str(&format!(
                    "; early container log tail (captured before removal): {tail}"
                ));
            }
            if tail_failures > 0 {
                context.push_str(&format!(
                    "; log tail capture failed on {tail_failures} probe failure(s) (last: {})",
                    last_tail_error.as_deref().unwrap_or("(empty)"),
                ));
            }
            return Err(format!(
                "app {} ready probe did not pass within {}s (container {container}): {last}; {context}",
                plan.name,
                probe_timeout().as_secs()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub(crate) fn probe_app(
    podman: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    kind: &str,
) -> Result<(), String> {
    probe_app_in(podman, &plan.container, plan, target, port, kind)
}

pub(crate) fn probe_targets(plan: &AppPlan) -> bool {
    plan.contract
        .pointer("/network/default")
        .and_then(Value::as_str)
        == Some("host")
}

pub(crate) fn probe_spec(contract: &Value) -> (String, u64, Option<String>) {
    let probe = contract
        .pointer("/entry/probe")
        .or_else(|| contract.pointer("/probe"));
    let kind = probe
        .and_then(|p| p.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let host_param = probe
        .and_then(|p| p.get("host_param"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let port = probe
        .and_then(|p| p.get("port"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (kind, port, host_param)
}
