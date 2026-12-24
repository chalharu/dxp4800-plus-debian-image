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
            return Err(format!(
                "app {} ready probe did not pass within {}s (container {container}): {last}",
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
