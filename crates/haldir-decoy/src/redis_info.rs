//! `INFO` and the settings of the two versions, as servers of the packages of Debian gave them.

use haldir_core::Company;

use crate::persist::{DecoyState, SERVICE_REDIS, now_unix_ms, now_unix_us};
use crate::redis_data::Entry;

const MB: u64 = 1024 * 1024;

pub(crate) struct Version {
    pub(crate) number: &'static str,
    pub(crate) is_old: bool,
    info: &'static str,
    config: &'static str,
    /// Of Debian 11 and 12, which have these versions.
    kernels: [&'static str; 4],
}

const VERSIONS: [Version; 2] = [
    Version {
        number: "6.0.16", is_old: true,
        info: include_str!("facts/redis_6_0_info.txt"), config: include_str!("facts/redis_6_0_config.txt"),
        kernels: ["5.10.0-28-amd64", "5.10.0-32-amd64", "5.10.0-33-amd64", "5.10.0-34-amd64"],
    },
    Version {
        number: "7.0.15", is_old: false,
        info: include_str!("facts/redis_7_0_info.txt"), config: include_str!("facts/redis_7_0_config.txt"),
        kernels: ["6.1.0-26-amd64", "6.1.0-28-amd64", "6.1.0-31-amd64", "6.1.0-37-amd64"],
    },
];

pub(crate) fn version(company: &Company) -> &'static Version {
    &VERSIONS[company.choose("redis version", [0, 1])]
}

fn memory_limit(company: &Company) -> (u64, &'static str) {
    let limit = company.choose("redis maxmemory", [0, 256, 512, 1024, 2048]) * MB;
    (limit, if limit == 0 { "noeviction" } else { company.choose("redis policy", ["allkeys-lru", "volatile-lru", "allkeys-lfu"]) })
}

/// All settings, in the order of the program.
pub(crate) fn settings(company: &Company) -> impl Iterator<Item = (&'static str, String)> {
    let (limit, policy) = memory_limit(company);
    version(company).config.lines().map(move |line| {
        let (name, value) = line.split_once(' ').unwrap_or((line, ""));
        (name, value.replace("@maxmemory@", &limit.to_string()).replace("@policy@", policy))
    })
}

/// As Redis writes sizes for people.
fn human(bytes: u64) -> String {
    let size = bytes as f64;
    match bytes {
        0..1024 => format!("{bytes}B"),
        1024..1_048_576 => format!("{:.2}K", size / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.2}M", size / 1_048_576.0),
        _ => format!("{:.2}G", size / 1_073_741_824.0),
    }
}

/// When the data was saved last: at some minute of the last hours.
pub(crate) fn last_save(company: &Company, now: u64) -> u64 {
    let every = company.number("redis saves", 900, 3_600);
    now.saturating_sub((now + company.number("redis save offset", 0, every)) % every)
}

/// The sections that somebody asked for, all of them if they named none.
pub(crate) fn info(state: &DecoyState, wanted: &[String], entries: &[Entry]) -> String {
    let all = wanted.is_empty() || wanted.iter().any(|name| ["all", "default", "everything"].iter().any(|all| name.eq_ignore_ascii_case(all)));
    let mut text = numbers(state);
    if !entries.is_empty() {
        let expires = entries.iter().filter(|entry| entry.ttl.is_some()).count();
        let average = entries.iter().filter_map(|entry| entry.ttl).sum::<u64>() / (expires as u64).max(1);
        text.push_str(&format!("\n# Keyspace\ndb0:keys={},expires={expires},avg_ttl={average}\n", entries.len()));
    } else {
        text.push_str("\n# Keyspace\n");
    }
    let sections = text.split("\n\n").filter(|section| {
        let name = section.trim_start_matches("# ").lines().next().unwrap_or_default();
        all || wanted.iter().any(|wanted| wanted.eq_ignore_ascii_case(name))
    });
    let mut chosen = sections.map(|section| section.trim_end().replace('\n', "\r\n") + "\r\n").collect::<Vec<_>>().join("\r\n");
    if chosen.trim().is_empty() { chosen.clear(); }
    chosen
}

fn numbers(state: &DecoyState) -> String {
    let company = &state.company;
    let now_ms = now_unix_ms();
    let (now, uptime) = (now_ms / 1_000, state.uptime_secs(SERVICE_REDIS));
    let used = company.number("redis memory", 1_300_000, 2_900_000) + now / 20 % 61 * 1_040;
    let peak = used + company.number("redis peak", 200_000, 9 * MB);
    let allocated = used + company.number("redis allocated", 200_000, 700_000);
    let active = allocated + company.number("redis active", 200_000, 900_000);
    let resident = active + company.number("redis resident", 2 * MB, 6 * MB);
    let rss = resident + company.number("redis rss", MB, 5 * MB);
    let overhead = company.number("redis overhead", 860_000, 1_100_000);
    let system = company.choose("redis machine", [2_063_835_136u64, 4_108_496_896, 8_330_874_880, 16_773_111_808]);
    // About so many commands in a second.
    let rate = company.number("redis commands", 2, 40);
    let commands = uptime * rate + now_ms % 1_000 * rate / 1_000;
    let connections = uptime / company.number("redis connections", 7, 90) + 1;
    let hits = commands / 10 * company.number("redis hits", 5, 9);
    // How long a command and its answer are.
    let (bytes_in, bytes_out) = (company.number("redis bytes in", 38, 120), company.number("redis bytes out", 90, 900));
    let share = |a: u64, b: u64| format!("{:.2}", a as f64 / b.max(1) as f64);
    let percent = |a: u64, b: u64| format!("{:.2}", a as f64 * 100.0 / b.max(1) as f64);
    let version = version(company);
    let kernel = company.choose("redis kernel", version.kernels);
    let cpu = |what: &str| format!("{}.{:06}", uptime / company.number(what, 700, 1_900), now_ms % 1_000_000);
    let (limit, policy) = memory_limit(company);
    let mut text = version.info.to_owned();
    for (name, value) in [
        ("maxmemory", limit.to_string()), ("maxmemory_human", human(limit)), ("policy", policy.to_owned()),
        ("kernel", kernel.to_owned()), ("pid", company.number("redis pid", 420, 990).to_string()),
        ("run_id", company.hex("redis run", 40)), ("replid", company.hex("redis replication", 40)),
        ("uptime", uptime.to_string()), ("days", (uptime / 86_400).to_string()), ("lru", (now & 0x00ff_ffff).to_string()),
        ("now_usec", now_unix_us().to_string()),
        ("clients", (company.number("redis clients", 3, 19) + now / 60 % 3).to_string()),
        ("used", used.to_string()), ("used_human", human(used)), ("rss", rss.to_string()), ("rss_human", human(rss)),
        ("peak", peak.to_string()), ("peak_human", human(peak)), ("peak_perc", percent(used, peak)),
        ("overhead", overhead.to_string()), ("dataset", (used - overhead).to_string()),
        ("dataset_perc", percent(used - overhead, used)), ("allocated", allocated.to_string()),
        ("active", active.to_string()), ("resident", resident.to_string()),
        ("system", system.to_string()), ("system_human", human(system)),
        ("frag_ratio", share(active, allocated)), ("frag", (active - allocated).to_string()),
        ("arss_ratio", share(resident, active)), ("arss", (resident - active).to_string()),
        ("over_ratio", share(rss, resident)), ("over", (rss - resident).to_string()),
        ("mem_ratio", share(rss, used)), ("mem_frag", (rss - used).to_string()),
        ("saved", last_save(company, now).to_string()), ("changes", (now.saturating_sub(last_save(company, now)) / company.number("redis changes", 40, 400)).to_string()),
        ("cow", (company.number("redis cow", 90, 700) * 4_096).to_string()),
        ("saves", (uptime / company.number("redis saves", 900, 3_600) + 1).to_string()),
        ("connections", connections.to_string()), ("commands", commands.to_string()),
        ("ops", (rate + now % 3).to_string()), ("net_in", (commands * bytes_in + connections * 31).to_string()), ("net_out", (commands * bytes_out + connections * 5).to_string()),
        ("kbps_in", share(rate * bytes_in, 1_024)), ("kbps_out", share(rate * bytes_out, 1_024)),
        ("hits", hits.to_string()), ("misses", (hits / company.number("redis misses", 6, 60)).to_string()),
        ("fork", company.number("redis fork", 190, 900).to_string()),
        ("cpu_sys", cpu("redis system time")), ("cpu_user", cpu("redis user time")),
        ("expire_ms", (uptime / company.number("redis expiry", 15, 90)).to_string()), ("reads", (commands + connections).to_string()), ("writes", commands.to_string()),
    ] {
        text = text.replace(&format!("@{name}@"), &value);
    }
    text
}
