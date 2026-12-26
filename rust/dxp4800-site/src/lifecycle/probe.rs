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

fn probe_once_in(
    podman: &str,
    container: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<(), String> {
    let script = render_probe_script(&plan.contract, &plan.params, target, port, probe_kind)?;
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
            parts.push(format!(
                "container log tail: {}",
                if tail.is_empty() { "(empty)" } else { &tail }
            ));
        }
        Ok(_) => parts.push("container log tail unavailable (logs failed)".to_string()),
        Err(e) => parts.push(format!("container log tail unavailable: {e}")),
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
    loop {
        match probe_once_in(podman, container, plan, target, port, kind) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
        if Instant::now() >= deadline {
            let context = container_exit_context(podman, container);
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
