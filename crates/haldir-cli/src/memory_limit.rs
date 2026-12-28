//! How much memory the system lets this process use: `MemoryMax` of the unit, or the limit of a container.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static LIMIT: OnceLock<Option<u64>> = OnceLock::new();

/// The smallest limit from the control group of this process up to the root, or `None` without any.
///
/// It is read once. The first call has to come before the sandbox, which hides `/sys`.
pub fn memory_limit() -> Option<u64> {
    *LIMIT.get_or_init(|| {
        let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        smallest_limit(Path::new("/sys/fs/cgroup"), &own)
    })
}

fn smallest_limit(root: &Path, own: &str) -> Option<u64> {
    // Version 2 has the line `0::/path`; with version 1 memory has a tree of its own.
    let group = |line: &str| {
        let (_, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        let relative = path.trim_start_matches('/').to_owned();
        match controllers {
            "" => Some((root.to_owned(), relative, "memory.max")),
            list if list.split(',').any(|c| c == "memory") => Some((root.join("memory"), relative, "memory.limit_in_bytes")),
            _ => None,
        }
    };
    own.lines().filter_map(group).flat_map(|(tree, path, file)| {
        // Inside a container the path can be that of the host, and only the root is there.
        let mut dir: PathBuf = tree.join(path);
        let mut limits = Vec::new();
        while dir.starts_with(&tree) {
            limits.extend(std::fs::read_to_string(dir.join(file)).ok().and_then(|text| text.trim().parse::<u64>().ok()));
            if !dir.pop() { break; }
        }
        limits
    }).min().filter(|limit| *limit < 1 << 50)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_limit_on_the_way_up_counts() {
        let dir = tempfile::tempdir().expect("dir");
        let unit = dir.path().join("system.slice/haldir.service");
        std::fs::create_dir_all(&unit).expect("unit");
        std::fs::write(unit.join("memory.max"), "max\n").expect("max");
        assert_eq!(smallest_limit(dir.path(), "0::/system.slice/haldir.service\n"), None);
        std::fs::write(dir.path().join("system.slice/memory.max"), "536870912\n").expect("slice");
        assert_eq!(smallest_limit(dir.path(), "0::/system.slice/haldir.service\n"), Some(512 << 20));
        std::fs::write(unit.join("memory.max"), "268435456\n").expect("unit limit");
        assert_eq!(smallest_limit(dir.path(), "0::/system.slice/haldir.service\n"), Some(256 << 20));
        std::fs::write(dir.path().join("memory.max"), "134217728\n").expect("container");
        assert_eq!(smallest_limit(dir.path(), "0::/docker/of/the/host\n"), Some(128 << 20));
        assert_eq!(smallest_limit(dir.path(), "0::/../../other\n"), Some(128 << 20));

        let old = dir.path().join("memory/system.slice/haldir.service");
        std::fs::create_dir_all(&old).expect("version 1");
        std::fs::write(old.join("memory.limit_in_bytes"), "9223372036854771712\n").expect("none");
        assert_eq!(smallest_limit(dir.path(), "4:cpu,cpuacct:/\n9:memory:/system.slice/haldir.service\n"), None);
        std::fs::write(old.join("memory.limit_in_bytes"), "268435456\n").expect("limit");
        assert_eq!(smallest_limit(dir.path(), "9:memory:/system.slice/haldir.service\n"), Some(256 << 20));
    }
}
