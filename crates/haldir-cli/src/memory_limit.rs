//! How much memory there is for this process: `MemoryMax` of the unit or the limit of a container, or else half of the
//! machine. And how much of that is gone, to this process or to the others on the machine.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use haldir_http::MemoryInUse;

static LIMIT: OnceLock<Option<Limit>> = OnceLock::new();

/// The smallest limit from the control group of this process up to the root, or half of the machine without any. `None` if
/// the system says nothing about its memory.
///
/// It is read once. The first call has to come before the sandbox, which hides `/sys`.
pub fn memory_limit() -> Option<u64> { limit().map(|limit| limit.bytes) }

/// How much of it cannot be had any more. The files stay open, for the same reason.
pub fn memory_in_use() -> Option<MemoryInUse> { limit()?.in_use.clone() }

fn limit() -> Option<&'static Limit> {
    LIMIT.get_or_init(|| {
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        Limit::find(Path::new("/sys/fs/cgroup"), &own, Machine::open(Path::new("/")))
    }).as_ref()
}

/// The names that the files of one version have.
#[derive(Clone, Copy)]
struct Files { limit: &'static str, in_use: &'static str, caches: [&'static str; 2] }

const VERSION_2: Files = Files { limit: "memory.max", in_use: "memory.current", caches: ["active_file ", "inactive_file "] };
const VERSION_1: Files = Files { limit: "memory.limit_in_bytes", in_use: "memory.usage_in_bytes", caches: ["total_active_file ", "total_inactive_file "] };

struct Limit { bytes: u64, in_use: Option<MemoryInUse> }

impl Limit {
    fn find(root: &Path, own: &str, machine: Option<Machine>) -> Option<Self> {
        let groups = Self::all(root, own);
        let Some(bytes) = groups.iter().map(|(bytes, ..)| *bytes).min() else {
            let machine = machine?;
            let bytes = machine.all / 2;
            return Some(Self { bytes, in_use: Some(MemoryInUse::new(move || Some(bytes.saturating_sub(machine.available()?)))) });
        };
        let open = |(bytes, dir, files): (u64, PathBuf, Files)| open(&dir, files).filter(|group| look(group, files).is_some()).map(|group| (bytes, group, files));
        let groups: Option<Vec<_>> = groups.into_iter().map(open).collect();
        let in_use = groups.map(|groups| MemoryInUse::new(move || {
            // What the others in a slice or a container, or on the machine, have taken is gone too, however much the limit allows.
            let mut left = machine.as_ref().and_then(Machine::available).unwrap_or(bytes);
            for (limit, group, files) in &groups { left = left.min(limit.saturating_sub(look(group, *files)?)); }
            Some(bytes.saturating_sub(left))
        }));
        Some(Self { bytes, in_use })
    }

    /// Those from the own group up to the root.
    fn all(root: &Path, own: &str) -> Vec<(u64, PathBuf, Files)> {
        // Version 2 has the line `0::/path`; with version 1 memory has a tree of its own.
        let group = |line: &str| {
            let (_, rest) = line.split_once(':')?;
            let (controllers, path) = rest.split_once(':')?;
            let relative = path.trim_start_matches('/').to_owned();
            match controllers {
                "" => Some((root.to_owned(), relative, VERSION_2)),
                list if list.split(',').any(|c| c == "memory") => Some((root.join("memory"), relative, VERSION_1)),
                _ => None,
            }
        };
        own.lines().filter_map(group).flat_map(|(tree, path, files)| {
            // Inside a container the path can be that of the host, and only the root is there.
            let mut dir: PathBuf = tree.join(path);
            let mut limits = Vec::new();
            while dir.starts_with(&tree) {
                let bytes = std::fs::read_to_string(dir.join(files.limit)).ok().and_then(|text| text.trim().parse::<u64>().ok());
                limits.extend(bytes.map(|bytes| (bytes, dir.clone(), files)));
                if !dir.pop() { break; }
            }
            limits
        }).filter(|(bytes, ..)| *bytes < 1 << 50).collect()
    }
}

/// What Linux wants to have free at least, `vm.min_free_kbytes`, on a usual machine. Less if that is a twentieth of it.
const LEAST_FREE: u64 = 66 << 20;

/// The memory of the whole machine.
struct Machine { all: u64, files: Vec<File> }

impl Machine {
    /// The unit of the installer hides `/proc/meminfo` with `ProcSubset=pid`. What each node has says the same.
    fn open(root: &Path) -> Option<Self> {
        let nodes = || {
            let nodes = std::fs::read_dir(root.join("sys/devices/system/node")).ok()?;
            Some(nodes.flatten().filter_map(|node| File::open(node.path().join("meminfo")).ok()).collect::<Vec<_>>())
        };
        let files = File::open(root.join("proc/meminfo")).ok().map(|file| vec![file]).or_else(nodes)?;
        let mut machine = Self { all: 0, files };
        machine.all = machine.sum("MemTotal:")?;
        machine.available().filter(|_| machine.all > 0)?;
        Some(machine)
    }

    /// How many bytes a program could still get. The nodes do not say it, so it is counted as Linux does: what it keeps of
    /// files it gives back, but not all, and some of what is free it keeps for itself. Without that it was 179 MB too much on a
    /// machine with 4 GB, and with 150 MB left there still was room for everybody.
    fn available(&self) -> Option<u64> {
        if let Some(available) = self.sum("MemAvailable:") { return Some(available); }
        let files = self.sum("Active(file):")?.saturating_add(self.sum("Inactive(file):")?);
        let least = LEAST_FREE.min(self.all / 20);
        let step = (least / 4).max(self.all / 1000);
        Some(self.sum("MemFree:")?.saturating_sub(least + 2 * step).saturating_add(files - (files / 2).min(least + step)))
    }

    fn sum(&self, name: &str) -> Option<u64> {
        let of = |line: &str| line.strip_prefix("Node ").map_or(Some(line), |line| line.split_once(' ').map(|(_, line)| line))?.strip_prefix(name)?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok();
        self.files.iter().map(|file| text(file)?.lines().find_map(of)).try_fold(0, |sum: u64, kb| Some(sum.saturating_add(kb?.saturating_mul(1024))))
    }
}

fn open(dir: &Path, files: Files) -> Option<(File, File)> { Some((File::open(dir.join(files.in_use)).ok()?, File::open(dir.join("memory.stat")).ok()?)) }

/// What the system keeps of files is not counted. It takes that back when it needs the memory, and a daemon that has run for
/// some days has its log and its database in there.
fn look((in_use, stat): &(File, File), files: Files) -> Option<u64> {
    let in_use = text(in_use)?.trim().parse::<u64>().ok()?;
    let stat = text(stat)?;
    let cache = |name: &str| stat.lines().find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok());
    Some(files.caches.into_iter().filter_map(cache).fold(in_use, u64::saturating_sub))
}

fn text(file: &File) -> Option<String> {
    let mut text = vec![0; 8 * 1024];
    let read = file.read_at(&mut text, 0).ok()?;
    text.truncate(read);
    String::from_utf8(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smallest_limit(root: &Path, own: &str) -> Option<u64> { Limit::find(root, own, None).map(|limit| limit.bytes) }

    /// Writes files below a new directory.
    fn files(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("dir");
        for (name, text) in files { write(&dir, name, text); }
        dir
    }

    fn write(dir: &tempfile::TempDir, name: &str, text: &str) {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        std::fs::write(path, text).expect("file");
    }

    /// The limit of a group, and how many MiB of it are in use.
    fn found(group: &tempfile::TempDir, own: &str, machine: Option<Machine>) -> (u64, Option<u64>) {
        let limit = Limit::find(group.path(), own, machine).expect("limit");
        (limit.bytes >> 20, limit.in_use.map(|in_use| in_use.look().expect("in use") >> 20))
    }

    const STAT: &str = "anon 104857600\nfile 314572800\ninactive_file 209715200\nactive_file 104857600\n";

    /// A log that grew for days filled the group with what the system had read of it, and there would have been room for few.
    #[test]
    fn what_the_system_keeps_of_files_is_not_in_use() {
        let group = files(&[("memory.max", "536870912\n")]);
        assert_eq!(found(&group, "0::/\n", None), (512, None), "nobody can say");
        write(&group, "memory.current", "419430400\n");
        write(&group, "memory.stat", STAT);
        assert_eq!(found(&group, "0::/\n", None), (512, Some(100)));
        let old = files(&[("memory/memory.limit_in_bytes", "268435456\n"), ("memory/memory.usage_in_bytes", "104857600\n"),
            ("memory/memory.stat", "cache 7\ntotal_inactive_file 41943040\ntotal_active_file 20971520\n")]);
        assert_eq!(found(&old, "9:memory:/\n", None), (256, Some(40)));
    }

    /// With half of the machine as the limit, the site beside Haldir can need more than the other half.
    #[test]
    fn what_the_others_on_the_machine_have_taken_is_gone_too() {
        let meminfo = |free: u64| format!("MemTotal: 4194304 kB\nMemFree: 1 kB\nMemAvailable: {free} kB\nActive: 9 kB\nInactive(file): 1 kB\nActive(file): 1 kB\n");
        let machine = files(&[("proc/meminfo", &meminfo(2 << 20))]);
        let group = files(&[("memory.max", "2147483648\n"), ("memory.current", "419430400\n"), ("memory.stat", STAT)]);
        let look = || found(&group, "0::/\n", Machine::open(machine.path()));
        assert_eq!(look(), (2048, Some(100)), "there is more than Haldir may have");
        write(&machine, "proc/meminfo", &meminfo(300 << 10));
        assert_eq!(look(), (2048, Some(2048 - 300)));
    }

    /// The container had 2 GB, and the unit in it 1 GB. The site beside Haldir took nearly all of the container.
    #[test]
    fn a_fuller_group_further_up_counts() {
        let group = files(&[("memory.max", "2147483648\n"), ("memory.current", "2040109465\n"), ("memory.stat", "inactive_file 0\nactive_file 0\n"),
            ("unit/memory.max", "1073741824\n"), ("unit/memory.current", "419430400\n"), ("unit/memory.stat", STAT)]);
        assert_eq!(found(&group, "0::/unit\n", None), (1024, Some(1024 - 102 - 1)));
    }

    #[test]
    fn without_a_limit_half_of_the_machine_counts() {
        let node = |n: u8, free: u64| format!("\nNode {n} MemTotal:       2097152 kB\nNode {n} MemFree: {free} kB\nNode {n} Active(file): 0 kB\nNode {n} Inactive(file): 51200 kB\n");
        let machine = files(&[("sys/devices/system/node/node0/meminfo", &node(0, 512 << 10)), ("sys/devices/system/node/node1/meminfo", &node(1, 924 << 10)), ("sys/devices/system/node/possible", "0-1\n")]);
        let group = files(&[("memory.max", "max\n")]);
        assert_eq!(found(&group, "0::/\n", Machine::open(machine.path())), (2048, Some(2048 - 512 - 924 - 100 + 99 + 50)), "not all of what is free or in files");
        // As measured on a machine with 4 GB, where Linux itself said 156 MB.
        let node = "Node 0 MemTotal: 4015384 kB\nNode 0 MemFree: 149504 kB\nNode 0 Active(file): 93536 kB\nNode 0 Inactive(file): 100000 kB\n";
        let machine = files(&[("sys/devices/system/node/node0/meminfo", node)]);
        let available = Machine::open(machine.path()).and_then(|machine| machine.available()).expect("available") >> 20;
        assert!((146..=166).contains(&available), "{available}");
        assert!(Machine::open(group.path()).is_none() && Limit::find(group.path(), "", None).is_none());
    }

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
