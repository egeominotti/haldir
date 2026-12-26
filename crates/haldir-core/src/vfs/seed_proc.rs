use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::builtins_sys::{KERNEL_RELEASE, KERNEL_VERSION};
use super::metadata::DEVICES;
use super::overlay::BaseEntry;

const CPUS: usize = 4;

/// Header of a 64-bit x86 program. The files hold nothing else; `ls` reports a plausible size.
const ELF_HEADER: &str = "\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0\x01\0\0\0\
\x30\x6d\0\0\0\0\0\0\x40\0\0\0\0\0\0\0\x28\x23\x02\0\0\0\0\0\0\0\0\0\x40\0\x38\0\x0d\0\x40\0\x1f\0\x1e\0";

/// Programs present in both `/usr/bin` and `/bin`, which are one directory on Ubuntu.
const PROGRAMS: &[&str] = &[
    "bash",
    "cat",
    "cp",
    "echo",
    "env",
    "find",
    "grep",
    "head",
    "hostname",
    "id",
    "ip",
    "ls",
    "mkdir",
    "mv",
    "nc",
    "ps",
    "rm",
    "sh",
    "ss",
    "ssh",
    "sudo",
    "systemctl",
    "tail",
    "touch",
    "uname",
    "wc",
    "whoami",
];

/// Adds the directories, programs, devices and `/proc` files of a running system. Together with
/// the rest of the seed they stay below half of the inode limit, because `rm -rf /*` needs one
/// overlay inode for each.
pub(super) fn add_system_files(base: &mut BTreeMap<String, BaseEntry>) {
    for dir in [
        "/bin",
        "/boot",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/lib",
        "/lib64",
        "/media",
        "/mnt",
        "/opt",
        "/proc/1",
        "/proc/self",
        "/run",
        "/sbin",
        "/sys",
        "/usr/lib",
        "/usr/local",
        "/usr/sbin",
    ] {
        base.insert(dir.to_owned(), BaseEntry::Dir);
    }
    let mut add = |path: String, content: String| base.insert(path, BaseEntry::File(content));
    for name in PROGRAMS {
        for dir in ["/bin", "/usr/bin"] {
            add(format!("{dir}/{name}"), ELF_HEADER.to_owned());
        }
    }
    add("/usr/sbin/sshd".to_owned(), ELF_HEADER.to_owned());
    for (device, _) in DEVICES {
        add((*device).to_owned(), String::new());
    }

    let mut cpuinfo = String::new();
    for cpu in 0..CPUS {
        let _ = write!(
            cpuinfo,
            "processor\t: {cpu}\n\
vendor_id\t: GenuineIntel\n\
cpu family\t: 6\n\
model\t\t: 85\n\
model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n\
stepping\t: 7\n\
microcode\t: 0x5003707\n\
cpu MHz\t\t: 2499.998\n\
cache size\t: 36608 KB\n\
physical id\t: 0\n\
siblings\t: {CPUS}\n\
core id\t\t: {cpu}\n\
cpu cores\t: {CPUS}\n\
fpu\t\t: yes\n\
flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc aes avx avx2 avx512f hypervisor\n\
bogomips\t: 4999.99\n\
address sizes\t: 46 bits physical, 48 bits virtual\n\n"
        );
    }
    let version = format!(
        "Linux version {KERNEL_RELEASE} (buildd@lcy02-amd64-103) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) {KERNEL_VERSION}\n"
    );
    for (name, content) in [
        ("cpuinfo", cpuinfo.as_str()),
        ("version", version.as_str()),
        ("uptime", "5702.41 22397.18\n"),
        ("loadavg", "0.08 0.03 0.01 1/187 2241\n"),
        ("1/cgroup", "0::/init.scope\n"),
        (
            "meminfo",
            "MemTotal:        8131264 kB\n\
MemFree:         5212880 kB\n\
MemAvailable:    7204512 kB\n\
Buffers:           61244 kB\n\
Cached:          2108836 kB\n\
SwapCached:            0 kB\n\
SwapTotal:             0 kB\n\
SwapFree:              0 kB\n",
        ),
        (
            "mounts",
            "/dev/root / ext4 rw,relatime,discard,errors=remount-ro 0 0\n\
devtmpfs /dev devtmpfs rw,nosuid,noexec,relatime,size=4061424k,nr_inodes=1015356,mode=755 0 0\n\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\n\
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\n\
tmpfs /run tmpfs rw,nosuid,nodev,size=1626256k,nr_inodes=819200,mode=755,inode64 0 0\n\
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n",
        ),
        (
            "self/status",
            "Name:\tcat\n\
Umask:\t0002\n\
State:\tR (running)\n\
Tgid:\t2241\n\
Pid:\t2241\n\
PPid:\t2190\n\
TracerPid:\t0\n\
Uid:\t1000\t1000\t1000\t1000\n\
Gid:\t1000\t1000\t1000\t1000\n\
Groups:\t27 1000\n\
Threads:\t1\n\
Seccomp:\t0\n",
        ),
    ] {
        add(format!("/proc/{name}"), content.to_owned());
    }
}
