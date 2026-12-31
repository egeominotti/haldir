use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::host::ShellHost;
use super::metadata::DEVICES;
use super::overlay::BaseEntry;
use super::seed::add_dir;
use crate::Moment;

/// Header of a 64-bit x86 program. The files hold nothing else; `ls` reports the size of the real one.
pub(super) const ELF_HEADER: &str = "\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0\x01\0\0\0\
\x30\x6d\0\0\0\0\0\0\x40\0\0\0\0\0\0\0\x28\x23\x02\0\0\0\0\0\0\0\0\0\x40\0\x38\0\x0d\0\x40\0\x1f\0\x1e\0";

/// When a package was built: these files keep the date of it.
const COREUTILS: u64 = 1_787_670_543;
const PROCPS: u64 = 1_783_953_788;
const IPROUTE: u64 = 1_776_236_023;
/// For a machine that was not updated since: the last packages before the release.
const RELEASE: Moment = Moment::at(1_712_591_848);

/// Programs present in both `/usr/bin` and `/bin`, which are one directory on Ubuntu, with the size
/// and the date that they have in the packages of Ubuntu 24.04.
pub(super) const PROGRAMS: &[(&str, usize, u64)] = &[
    ("bash", 1_446_024, 1_711_874_463),
    ("cat", 39_384, COREUTILS),
    ("cp", 141_848, COREUTILS),
    ("date", 109_064, COREUTILS),
    ("df", 89_168, COREUTILS),
    ("echo", 35_208, COREUTILS),
    ("env", 48_072, COREUTILS),
    ("find", 204_264, 1_712_591_848),
    ("free", 27_008, PROCPS),
    ("grep", 186_824, 1_712_591_919),
    ("head", 43_528, COREUTILS),
    ("hostname", 22_760, 1_712_591_941),
    ("id", 39_432, COREUTILS),
    ("ip", 772_920, IPROUTE),
    ("last", 35_200, 1_712_671_357),
    ("ls", 142_312, COREUTILS),
    ("mkdir", 76_296, COREUTILS),
    ("mv", 137_752, COREUTILS),
    ("nc", 39_560, 1_712_592_860),
    ("ps", 146_424, PROCPS),
    ("rm", 59_912, COREUTILS),
    ("sh", 129_784, 1_711_874_846),
    ("ss", 132_168, IPROUTE),
    ("ssh", 846_888, 1_791_479_958),
    ("sudo", 282_032, 1_791_294_693),
    ("systemctl", 1_501_304, 1_791_790_576),
    ("tail", 64_032, COREUTILS),
    ("touch", 96_776, COREUTILS),
    ("uname", 35_336, COREUTILS),
    ("uptime", 14_720, PROCPS),
    ("w", 27_008, PROCPS),
    ("wc", 55_824, COREUTILS),
    ("who", 59_928, COREUTILS),
    ("whoami", 35_336, COREUTILS),
];

/// Date of a program that was built at `built`, on a machine that was last updated at `updated`.
pub(super) fn program_date(built: u64, updated: Moment) -> Moment {
    let built = Moment::at(built);
    if built <= updated { built } else { RELEASE.min(updated) }
}

/// Adds the directories, programs, devices and `/proc` files of a running system. Together with
/// the rest of the seed they stay around half of the inode limit, because `rm -rf /*` needs one
/// overlay inode for each.
pub(super) fn add_system_files(base: &mut BTreeMap<String, BaseEntry>, host: &ShellHost) {
    for dir in [
        "/bin", "/boot", "/dev/pts", "/dev/shm", "/lib", "/lib64", "/media", "/mnt", "/opt", "/proc/1", "/proc/self",
        "/run", "/sbin", "/srv", "/sys", "/usr/lib", "/usr/local", "/usr/sbin",
    ] {
        add_dir(base, dir);
    }
    let mut add = |path: String, content: String| base.insert(path, BaseEntry::File(content));
    for (name, ..) in PROGRAMS {
        for dir in ["/bin", "/usr/bin"] {
            add(format!("{dir}/{name}"), ELF_HEADER.to_owned());
        }
    }
    add("/usr/sbin/sshd".to_owned(), ELF_HEADER.to_owned());
    for (device, _) in DEVICES {
        add((*device).to_owned(), String::new());
    }
    let memory = host.memory_kib();
    let free = whole_pages(memory / 100 * host.company.number("free memory", 11, 58));
    let cached = whole_pages(memory / 100 * host.company.number("cached memory", 18, 34));
    let half = memory / 2;
    for (name, content) in [
        ("cpuinfo", cpuinfo(host)),
        ("version", host.kernel.banner()),
        ("1/cgroup", "0::/init.scope\n".to_owned()),
        (
            "meminfo",
            format!(
                "MemTotal:       {memory:>8} kB\nMemFree:        {free:>8} kB\nMemAvailable:   {:>8} kB\n\
Buffers:        {:>8} kB\nCached:         {cached:>8} kB\nSwapCached:            0 kB\nSwapTotal:             0 kB\n\
SwapFree:              0 kB\n",
                free + whole_pages(cached * 9 / 10),
                whole_pages(memory / 1_000 * host.company.number("buffers", 6, 30)),
            ),
        ),
        (
            "mounts",
            format!(
                "/dev/{} / ext4 rw,relatime,discard,errors=remount-ro 0 0\n\
devtmpfs /dev devtmpfs rw,nosuid,noexec,relatime,size={half}k,nr_inodes={},mode=755,inode64 0 0\n\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\n\
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\n\
tmpfs /run tmpfs rw,nosuid,nodev,size={}k,nr_inodes=819200,mode=755,inode64 0 0\n\
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n",
                host.company.choose("disk", ["root", "sda1", "vda1", "nvme0n1p1", "sda2", "vda2"]),
                half / 4,
                memory / 5,
            ),
        ),
    ] {
        add(format!("/proc/{name}"), content);
    }
}

impl ShellHost {
    pub(super) fn memory_kib(&self) -> u64 {
        // The kernel keeps some of it for itself, and never the same.
        whole_pages(self.cpus * 2_097_152 - self.company.number("reserved memory", 150_000, 330_000))
    }

    /// Load of the last 1, 5 and 15 minutes, in hundredths.
    pub(super) fn load(&self, now: Moment) -> [u64; 3] {
        [(60, 34), (300, 24), (900, 14)].map(|(secs, most)| {
            self.company.number(&format!("load {secs} {}", now.secs() / secs), 0, most)
        })
    }
}

/// Memory is counted in pages of 4 KiB.
const fn whole_pages(kib: u64) -> u64 {
    kib / 4 * 4
}

pub(super) fn uptime(host: &ShellHost, now: Moment) -> String {
    let up = now.secs().saturating_sub(host.boot.secs());
    let part = host.company.number(&now.iso(), 0, 100);
    let factor = host.cpus.saturating_mul(host.company.number("idle", 953, 996));
    let idle = (up / 1_000)
        .saturating_mul(factor)
        .saturating_add((up % 1_000).saturating_mul(factor) / 1_000);
    format!("{up}.{part:02} {idle}.{:02}\n", (part * 7 + 31) % 100)
}

/// `pid` is the last number that was given out.
pub(super) fn loadavg(host: &ShellHost, now: Moment, pid: u64) -> String {
    let [one, five, fifteen] = host.load(now).map(|load| format!("{}.{:02}", load / 100, load % 100));
    let tasks = host.company.number("tasks", 160, 290);
    format!("{one} {five} {fifteen} 1/{tasks} {pid}\n")
}

pub(super) fn own_status(host: &ShellHost, pid: u64, parent: u64) -> String {
    let id = host.uid_of(&host.user).unwrap_or(0);
    let mut groups: Vec<usize> = host.groups_of(&host.user).into_iter().map(|(id, _)| id).collect();
    groups.sort_unstable();
    let groups: String = groups.iter().map(|id| format!("{id} ")).collect();
    let umask = if id == 0 { "0022" } else { "0002" };
    format!(
        "Name:\tcat\nUmask:\t{umask}\nState:\tR (running)\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{parent}\nTracerPid:\t0\n\
Uid:\t{id}\t{id}\t{id}\t{id}\nGid:\t{id}\t{id}\t{id}\t{id}\nGroups:\t{groups}\nThreads:\t1\nSeccomp:\t0\n"
    )
}

fn cpuinfo(host: &ShellHost) -> String {
    let (vendor, family, model, name, stepping, mhz, cache) = host.company.choose("cpu", [
        ("GenuineIntel", 6, 85, "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz", 7, 2_499, 36_608),
        ("GenuineIntel", 6, 106, "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz", 6, 2_899, 55_296),
        ("GenuineIntel", 6, 79, "Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz", 1, 2_299, 46_080),
        ("AuthenticAMD", 23, 49, "AMD EPYC 7R32", 0, 2_799, 512),
        ("AuthenticAMD", 25, 1, "AMD EPYC 7R13 Processor", 1, 2_649, 512),
        ("AuthenticAMD", 23, 1, "AMD EPYC 7571", 2, 2_199, 512),
    ]);
    let cpus = host.cpus;
    let mhz_part = host.company.number("cpu clock", 0, 1_000);
    let mut text = String::new();
    for cpu in 0..cpus {
        let _ = write!(
            text,
            "processor\t: {cpu}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\n\
model name\t: {name}\nstepping\t: {stepping}\ncpu MHz\t\t: {mhz}.{mhz_part:03}\ncache size\t: {cache} KB\n\
physical id\t: 0\nsiblings\t: {cpus}\ncore id\t\t: {}\ncpu cores\t: {}\nfpu\t\t: yes\n\
flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 \
ht syscall nx pdpe1gb rdtscp lm constant_tsc aes avx avx2 hypervisor\n\
bogomips\t: {}.{:02}\naddress sizes\t: {} bits physical, 48 bits virtual\n\n",
            cpu / 2, cpus.div_ceil(2), mhz * 2 + 1, mhz_part / 10, if vendor == "GenuineIntel" { 46 } else { 48 },
        );
    }
    text
}
