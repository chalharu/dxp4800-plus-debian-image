//! Release version parsing and ordering (split from schema).

/// Semantic release comparison: vMAJOR.MINOR.PATCH[-prerelease].
/// Missing/unparseable values compare equal (validation rejects bad shapes
/// elsewhere). Used to reject Base downgrades and classify only genuinely
/// newer Bases as forward-only.
fn parse_release_parts(s: &str) -> Option<(u64, u64, u64, Option<Vec<String>>)> {
    let v = s.trim().strip_prefix('v').unwrap_or(s.trim());
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut nums = core.split('.');
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    let patch = nums.next()?.parse().ok()?;
    if nums.next().is_some() {
        return None;
    }
    let pre = pre.map(|p| {
        p.split('.')
            .flat_map(|seg| seg.split('-'))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    });
    Some((major, minor, patch, pre.filter(|v| !v.is_empty())))
}

pub fn compare_releases(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    let pa = parse_release_parts(a)?;
    let pb = parse_release_parts(b)?;
    let core = (pa.0, pa.1, pa.2).cmp(&(pb.0, pb.1, pb.2));
    if core != Ordering::Equal {
        return Some(core);
    }
    match (pa.3, pb.3) {
        (None, None) => Some(Ordering::Equal),
        (None, Some(_)) => Some(Ordering::Greater),
        (Some(_), None) => Some(Ordering::Less),
        (Some(a), Some(b)) => {
            for (x, y) in a.iter().zip(b.iter()) {
                let xn = x.parse::<u64>().ok();
                let yn = y.parse::<u64>().ok();
                let ord = match (xn, yn) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            Some(a.len().cmp(&b.len()))
        }
    }
}

pub fn release_is_downgrade(want: &str, running: &str) -> bool {
    compare_releases(want, running) == Some(std::cmp::Ordering::Less)
}

pub fn release_is_newer(want: &str, running: &str) -> bool {
    compare_releases(want, running) == Some(std::cmp::Ordering::Greater)
}
