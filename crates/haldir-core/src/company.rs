//! The invented company of a node. Every decoy takes from here what it says about people, machines
//! and accounts, so they confirm each other, and two nodes do not tell the same story.

use std::net::Ipv4Addr;

use crate::Moment;

const STARTS: [&str; 24] = [
    "al", "bar", "cor", "dal", "el", "fen", "gar", "hol", "jor", "kal", "lun", "mar", "nor", "or",
    "pel", "quin", "ros", "sel", "tar", "ul", "ver", "wes", "yar", "zan",
];
const MIDDLES: [&str; 12] = ["a", "e", "i", "o", "ba", "da", "li", "mo", "na", "ri", "te", "vi"];
const ENDS: [&str; 12] =
    ["den", "dia", "gard", "len", "mont", "nor", "ra", "ris", "ston", "tis", "ven", "wick"];
const FIRST_NAMES: [&str; 32] = [
    "Anna", "Ben", "Carla", "David", "Elena", "Felix", "Grace", "Hugo", "Irene", "Jonas", "Karen",
    "Liam", "Marta", "Nils", "Olga", "Paul", "Rita", "Simon", "Tara", "Victor", "Wanda", "Yusuf",
    "Zoe", "Adam", "Clara", "Emil", "Julia", "Kevin", "Laura", "Mario", "Nadia", "Oscar",
];
const LAST_NAMES: [&str; 32] = [
    "Adler", "Baker", "Costa", "Dahl", "Ellis", "Fischer", "Garcia", "Hansen", "Ivanov", "Jansen",
    "Keller", "Lindt", "Moreau", "Novak", "Olsen", "Parker", "Quinn", "Romano", "Santos", "Turner",
    "Urban", "Vogel", "Walsh", "Young", "Zeller", "Bianchi", "Clark", "Duarte", "Evans", "Foster",
    "Gruber", "Hughes",
];
const REGIONS: [&str; 6] =
    ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ca-central-1", "ap-southeast-2"];
const SERVICES: [&str; 8] =
    ["billing", "orders", "accounts", "payments", "inventory", "shipping", "ledger", "catalog"];

/// Somebody who works there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub first: &'static str,
    pub last: &'static str,
    pub login: String,
    pub role: &'static str,
}

impl Person {
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first, self.last)
    }
}

/// One of its machines. The address is always a private one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub name: String,
    pub address: Ipv4Addr,
}

/// What the decoys of a node agree on. It follows from the node secret alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Company {
    seed: Seed,
    /// Lower case, one word.
    pub name: String,
    /// Domain of its machines, which does not exist on the internet.
    pub zone: String,
    pub region: &'static str,
    /// Number of its AWS account, twelve digits.
    pub account: u64,
    /// What the app behind the decoys does.
    pub service: &'static str,
    /// The first one runs the platform, the last one is no administrator.
    pub people: [Person; 4],
    pub app: Machine,
    pub db: Machine,
    pub cache: Machine,
    pub vault: Machine,
    pub cluster: Machine,
    pub database: String,
    pub db_user: String,
    pub bucket: String,
}

/// Shown nowhere, because the node secret can be tried against it.
#[derive(Clone, PartialEq, Eq)]
struct Seed([u8; 32]);

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("..")
    }
}

impl Seed {
    fn stream(&self, what: &str) -> blake3::OutputReader {
        blake3::Hasher::new_keyed(&self.0).update(what.as_bytes()).finalize_xof()
    }

    /// From `low` up to, but not including, `high`.
    fn number(&self, what: &str, low: u64, high: u64) -> u64 {
        let mut bytes = [0u8; 8];
        self.stream(what).fill(&mut bytes);
        low + u64::from_le_bytes(bytes) % high.saturating_sub(low).max(1)
    }

    fn choose<T: Copy, const N: usize>(&self, what: &str, options: [T; N]) -> T {
        const { assert!(N > 0) };
        options[self.number(what, 0, N as u64) as usize % N]
    }
}

impl Company {
    pub fn of(node_secret: &[u8; 32]) -> Self {
        let seed = Seed(blake3::derive_key("haldir 2026-12-30 invented company", node_secret));
        let name = [seed.choose("start", STARTS), seed.choose("middle", MIDDLES), seed.choose("end", ENDS)].concat();
        let zone = match seed.number("zone", 0, 5) {
            0 => format!("{name}.internal"),
            1 => format!("{name}.lan"),
            2 => format!("corp.{name}.internal"),
            3 => format!("{name}.corp"),
            _ => format!("int.{name}.intra"),
        };
        let service = seed.choose("service", SERVICES);
        let short = name.get(..3).unwrap_or("app").to_owned();
        let net = network(&seed);
        let machine = |role: &str, first: u8| {
            let number = seed.number(role, 1, 4);
            let name = match seed.number("host names", 0, 6) {
                0 => format!("prod-{role}-{number:02}"),
                1 => format!("{role}{number}"),
                2 => format!("{short}-{role}-{number}"),
                3 => format!("{role}-{short}-{number:02}"),
                4 => format!("{short}p{role}{number:02}"),
                _ => format!("{role}-prod-{number}"),
            };
            let [a, b, c, _] = net;
            Machine { name, address: Ipv4Addr::new(a, b, c, first + seed.number(role, 0, 20) as u8) }
        };
        let machines = [("app", 10), ("db", 40), ("redis", 70), ("vault", 100), ("k8s", 130)];
        let [app, db, cache, vault, cluster] = machines.map(|(role, first)| machine(role, first));
        let database = match seed.number("database", 0, 4) {
            0 => format!("{service}_prod"),
            1 => format!("{name}_{service}"),
            2 => format!("{name}_production"),
            _ => service.to_owned(),
        };
        let db_user = match seed.number("database user", 0, 4) {
            0 => format!("{service}_rw"),
            1 => format!("{name}_app"),
            2 => format!("svc_{service}"),
            _ => "app".to_owned(),
        };
        let bucket = format!("{name}-{service}-{}", seed.number("bucket", 1_000, 10_000));
        Self {
            region: seed.choose("region", REGIONS),
            account: seed.number("account", 100_000_000_000, 1_000_000_000_000),
            people: people(&seed),
            seed, name, zone, service, app, db, cache, vault, cluster, database, db_user, bucket,
        }
    }

    /// Picks one of several wordings, always the same one for the same `what`.
    pub fn choose<T: Copy, const N: usize>(&self, what: &str, options: [T; N]) -> T {
        self.seed.choose(what, options)
    }

    /// From `low` up to, but not including, `high`.
    pub fn number(&self, what: &str, low: u64, high: u64) -> u64 {
        self.seed.number(what, low, high)
    }

    /// `len` hexadecimal digits, for a build or a commit.
    pub fn hex(&self, what: &str, len: usize) -> String {
        let mut text: String = self.bytes(what, len.div_ceil(2)).iter().map(|byte| format!("{byte:02x}")).collect();
        text.truncate(len);
        text
    }

    /// What looks like the bytes of a key.
    pub fn bytes(&self, what: &str, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        self.seed.stream(what).fill(&mut bytes);
        bytes
    }

    /// `len` letters and digits, for a password.
    pub fn word(&self, what: &str, len: usize) -> String {
        const SIGNS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        self.bytes(what, len).iter().map(|byte| char::from(SIGNS[usize::from(*byte) % SIGNS.len()])).collect()
    }

    /// The name as people write it.
    pub fn title(&self) -> String {
        capital(&self.name)
    }

    /// When something that happens again and again has happened last, which is less than `within_secs` ago. It stays the same
    /// until it happens again.
    pub fn earlier(&self, what: &str, now_ms: u64, within_secs: u64) -> Moment {
        let (now, turn) = (now_ms / 1_000, (within_secs / 2).max(1));
        let in_turn = |n: u64| n.saturating_mul(turn).saturating_add(self.number(&format!("{what} {n}"), 0, turn));
        let this = now / turn;
        let at = Some(in_turn(this)).filter(|at| *at < now).unwrap_or_else(|| in_turn(this.saturating_sub(1)));
        Moment::at(at.min(now.saturating_sub(1)))
    }

    /// When something has happened once, long ago: from 2021 to 2025, and always the same.
    pub fn since(&self, what: &str, now_ms: u64) -> Moment {
        Moment::at(self.number(what, 1_609_459_200, 1_767_225_600).min(now_ms / 1_000))
    }

    pub fn fqdn(&self, machine: &Machine) -> String {
        format!("{}.{}", machine.name, self.zone)
    }

    pub fn mail(&self, person: &Person) -> String {
        format!("{}@{}", person.login, self.zone)
    }
}

/// `catalog` as `Catalog`.
pub(crate) fn capital(word: &str) -> String {
    let mut letters = word.chars();
    letters.next().map(|first| first.to_ascii_uppercase()).into_iter().chain(letters).collect()
}

/// The first three parts of a private /24 network.
fn network(seed: &Seed) -> [u8; 4] {
    let third = seed.number("third", 1, 250) as u8;
    match seed.number("network", 0, 3) {
        0 => [10, seed.number("second", 1, 250) as u8, third, 0],
        1 => [172, 16 + seed.number("second", 0, 16) as u8, third, 0],
        _ => [192, 168, third, 0],
    }
}

fn people(seed: &Seed) -> [Person; 4] {
    let style = seed.number("logins", 0, 4);
    let (first_at, last_at) = (seed.number("first names", 0, 32), seed.number("last names", 0, 32));
    let (first_step, last_step) = (seed.number("step", 0, 16) * 2 + 1, seed.number("last step", 0, 16) * 2 + 1);
    let mut number = 0u64;
    ["platform", "operations", "finance", "support"].map(|role| {
        // Odd steps through 32 names never come back to the same one within four.
        let first = FIRST_NAMES[((first_at + number * first_step) % 32) as usize];
        let last = LAST_NAMES[((last_at + number * last_step) % 32) as usize];
        number += 1;
        let (f, l) = (first.to_ascii_lowercase(), last.to_ascii_lowercase());
        let login = match style {
            0 => format!("{f}.{l}"),
            1 => format!("{}{l}", f.get(..1).unwrap_or("x")),
            2 => format!("{f}{}", l.get(..1).unwrap_or("x")),
            _ => format!("{l}.{f}"),
        };
        Person { first, last, login, role }
    })
}
