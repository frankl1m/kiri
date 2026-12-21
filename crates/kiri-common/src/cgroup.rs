//! Which cgroup v2 limits Kiri takes, and their values: one set of rules for
//! the engine, which refuses early, and the guest agent, which checks again
//! before it writes them.

/// Validates a Linux cgroup v2 `cpuset.cpus` or `cpuset.mems` list such as
/// `"0"`, `"0-3"`, or `"0,2-3"`.
pub fn valid_cpuset(val: &str) -> bool {
    if val.is_empty() || val.len() > 256 {
        return false;
    }
    for part in val.split(',') {
        if part.is_empty() {
            return false;
        }
        if let Some((a, b)) = part.split_once('-') {
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return false;
            }
            let (Ok(start), Ok(end)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                return false;
            };
            if start > end {
                return false;
            }
        } else if !part.bytes().all(|c| c.is_ascii_digit()) || part.parse::<u32>().is_err() {
            return false;
        }
    }
    true
}

/// Validates a cgroup v2 hugetlb page size token such as `"64KB"`, `"2MB"`, or `"1GB"`.
pub fn valid_hugetlb_page_size(size: &str) -> bool {
    if size.is_empty() || size.len() > 16 {
        return false;
    }
    let Some(digits) = size
        .strip_suffix("KB")
        .or_else(|| size.strip_suffix("MB"))
        .or_else(|| size.strip_suffix("GB"))
    else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

/// Validates a cgroup v2 `hugetlb.<page_size>.max` key.
pub fn valid_hugetlb_key(key: &str) -> bool {
    key.strip_prefix("hugetlb.")
        .and_then(|rest| rest.strip_suffix(".max"))
        .is_some_and(valid_hugetlb_page_size)
}

/// Whether a cgroup v2 unified `(key, val)` pair is allowlisted and valid.
pub fn is_allowed_unified(key: &str, val: &str) -> bool {
    match key {
        "memory.oom.group" => matches!(val, "0" | "1"),
        "memory.min" | "memory.low" | "memory.high" | "memory.swap.max" => val == "max" || val.parse::<u64>().is_ok(),
        "cpu.weight" => val.parse::<u64>().is_ok_and(|w| (1..=10_000).contains(&w)),
        "cpuset.cpus" | "cpuset.mems" => valid_cpuset(val),
        k if valid_hugetlb_key(k) => val == "max" || val.parse::<u64>().is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuset_and_hugetlb_values() {
        for ok in ["0", "0-3", "0,2-3,7"] {
            assert!(valid_cpuset(ok), "{ok:?}");
        }
        for bad in ["", "3-1", "0,", ",0", "0-1-2", "abc", "0 1"] {
            assert!(!valid_cpuset(bad), "{bad:?}");
        }
        for ok in ["hugetlb.64KB.max", "hugetlb.2MB.max", "hugetlb.1GB.max"] {
            assert!(valid_hugetlb_key(ok), "{ok:?}");
        }
        for bad in ["hugetlb.2MB.current", "hugetlb.0MB.max", "hugetlb.2Mi.max", "hugetlb..max"] {
            assert!(!valid_hugetlb_key(bad), "{bad:?}");
        }
        assert!(is_allowed_unified("cpuset.cpus", "0-1"));
        assert!(is_allowed_unified("cpuset.mems", "0"));
        assert!(is_allowed_unified("hugetlb.2MB.max", "2097152"));
        assert!(is_allowed_unified("hugetlb.1GB.max", "max"));
        assert!(!is_allowed_unified("cpuset.cpus", "2-1"));
        assert!(!is_allowed_unified("hugetlb.2MB.max", "-1"));
    }
}
