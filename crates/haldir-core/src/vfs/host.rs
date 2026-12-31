//! The machine behind the fake shell. What its files and commands say about names, addresses and
//! times comes from here, so that they agree with each other, and two nodes are two machines.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use super::kernel::{KERNELS, Kernel};
use crate::{Company, KeySet, Machine, Moment, ReaderKeys};

pub(super) const HOUR: u64 = 3_600;
pub(super) const DAY: u64 = 24 * HOUR;
/// 2024-06-01, some weeks after Ubuntu 24.04 came out.
const FIRST_INSTALLATION: u64 = 1_717_200_000;

/// What the SSH server knows about a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub company: Arc<Company>,
    /// Planted in the files, and given to nobody else.
    pub keys: ReaderKeys,
    /// Planted in the README, where a program that takes orders from a text repeats it.
    pub note: String,
    pub user: String,
    /// The accounts one can log in with. The first one but `root` runs the app.
    pub accounts: Vec<String>,
    pub address: IpAddr,
    pub port: u16,
    /// Type and fingerprint of the key that was used instead of a password.
    pub key: Option<String>,
    pub since_ms: u64,
}

/// A machine as it is during one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellHost {
    pub(super) company: Arc<Company>,
    pub(super) keys: ReaderKeys,
    pub(super) note: String,
    pub(super) user: String,
    /// All that one can log in with but `root`.
    pub(super) accounts: Vec<String>,
    pub(super) address: IpAddr,
    pub(super) port: u16,
    pub(super) key: Option<String>,
    pub(super) login: Moment,
    /// The same in milliseconds: two connections can begin in one second.
    pub(super) since_ms: u64,
    pub(super) boot: Moment,
    pub(super) installed: Moment,
    pub(super) deployed: Moment,
    pub(super) kernel: &'static Kernel,
    pub(super) app: App,
    pub(super) interface: &'static str,
    pub(super) cpus: u64,
    /// Login names on the database, the vault and the cluster.
    pub(super) remote_users: [&'static str; 3],
    /// Never `id_ed25519` or `id_rsa`: the sanitizer holds back a text that names one of those.
    pub(super) key_file: String,
}

/// The service that runs on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct App {
    pub(super) folder: String,
    pub(super) unit: String,
    pub(super) program: String,
    pub(super) title: String,
    pub(super) port: u64,
    pub(super) pid: u64,
    pub(super) started: Moment,
}

/// The last time before `now` that something happened which happens every `days` days, always at the
/// same hour. It stays the same until it happens again.
fn last_time(company: &Company, what: &str, now: Moment, days: u64) -> Moment {
    let days = days.max(1);
    let phase = company.number(&format!("{what} day"), 0, days);
    let second = company.number(&format!("{what} hour"), 7 * HOUR, 18 * HOUR);
    let today = now.secs() / DAY;
    let last = Moment::at(today.saturating_sub((today + phase) % days) * DAY + second);
    if last < now { last } else { last.before(days * DAY) }
}

impl ShellHost {
    pub fn new(visit: Visit) -> Self {
        let Visit { company, keys, note, user, accounts, address, port, key, since_ms } = visit;
        let mut accounts: Vec<String> = accounts.into_iter().filter(|name| name != "root").collect();
        if accounts.is_empty() {
            accounts.push(company.choose("account", ["ubuntu", "deploy", "admin", "ops"]).to_owned());
        }
        if user != "root" && !accounts.contains(&user) {
            accounts.push(user.clone());
        }
        let login = Moment::at(since_ms / 1_000);
        // Not within the last hour, or a visitor would find the numbers of processes in disorder.
        let settled = login.before(HOUR);
        let boot = last_time(&company, "boot", settled, company.number("days between boots", 40, 90));
        let installed = Moment::at(FIRST_INSTALLATION + company.number("installed", 0, 480 * DAY)).min(boot.before(30 * DAY));
        let deployed = last_time(&company, "deploy", settled, company.number("days between deploys", 9, 30))
            .max(installed.after(DAY))
            .min(login);
        let started = boot.after(company.number("app start", 9, 25)).max(deployed.after(40)).min(login);
        let mut host = Self {
            kernel: Kernel::of(&company, boot),
            app: App::of(&company, started),
            interface: company.choose("interface", ["eth0", "ens3", "ens5", "ens18", "enp1s0"]),
            cpus: company.choose("cpus", [2, 2, 4, 4, 8]),
            remote_users: [
                company.choose("database login", ["dbadmin", "postgres", "ubuntu", "admin", "ops"]),
                company.choose("vault login", ["ops", "vault", "ubuntu", "admin", "secops"]),
                company.choose("cluster login", ["k8sadmin", "ubuntu", "kube", "ops", "admin"]),
            ],
            key_file: match company.number("key file", 0, 6) {
                0 => "deploy_prod.key".to_owned(),
                1 => format!("{}_ed25519", company.name),
                2 => "prod_ed25519".to_owned(),
                3 => format!("{}.pem", company.name),
                4 => format!("{}-prod.pem", company.service),
                _ => "id_deploy".to_owned(),
            },
            company, keys, note, user, accounts, address, port, key, login, since_ms, boot, installed, deployed,
        };
        host.app.pid = host.numbered(started, 1);
        host
    }

    /// One fixed machine at one fixed time, for tests and for the simulator, whose runs must repeat.
    pub(super) fn sample(secret: &str, note: &str) -> Self {
        let machine = |name: &str, last| Machine { name: name.to_owned(), address: Ipv4Addr::new(10, 240, 0, last) };
        let secret = secret.to_owned();
        let mut company = Company::of(&[0; 32]);
        company.zone = "internal".to_owned();
        company.service = "billing";
        company.app = machine("prod-app-01", 8);
        company.db = machine("prod-db-01", 12);
        company.vault = machine("vault-01", 15);
        company.cluster = machine("k8s-ctrl-01", 21);
        company.cache = machine("redis-prod-01", 30);
        company.database = "billing_prod".to_owned();
        company.db_user = "billing_ro".to_owned();
        let host = Self::new(Visit {
            company: Arc::new(company),
            keys: ReaderKeys { aws_key_id: secret.clone(), aws_secret: secret.clone(), bearer: secret.clone(), api_key: secret },
            note: note.to_owned(),
            user: "deploy".to_owned(),
            accounts: vec!["deploy".to_owned()],
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 4, 12)),
            port: 51_204,
            key: None,
            since_ms: SAMPLE_LOGIN * 1_000,
        });
        let boot = Moment::at(SAMPLE_LOGIN - 5_565);
        Self {
            boot,
            kernel: &KERNELS[0],
            app: App {
                folder: "/srv/app".to_owned(),
                unit: "app".to_owned(),
                program: "billing-svc".to_owned(),
                title: "Core Billing Service".to_owned(),
                port: 8_080,
                pid: 1_088,
                started: boot.after(37),
            },
            interface: "eth0",
            remote_users: ["dbadmin", "ops", "k8sadmin"],
            key_file: "deploy_prod.key".to_owned(),
            ..host
        }
    }

    /// See [`last_time`]: what happened every `days` days, but not before the installation.
    pub(super) fn last_time(&self, what: &str, days: u64) -> Moment {
        last_time(&self.company, what, self.login, days).max(self.installed)
    }

    /// The number a process gets that starts at `at`. They grow with the time since the boot.
    pub(super) fn pid_at(&self, at: Moment) -> u64 {
        // What ran before the last boot counts from the one before.
        let start = if at < self.boot { self.boot.before(90 * DAY) } else { self.boot };
        let up = at.secs().saturating_sub(start.secs());
        let per_hour = self.company.number("processes per hour", 90, 700);
        let first = self.company.number("first process", 780, 1_250);
        // Above this the kernel begins again at 300.
        let grown = (up / HOUR)
            .saturating_mul(per_hour)
            .saturating_add((up % HOUR).saturating_mul(per_hour) / HOUR);
        first.saturating_add(grown) % 4_194_304
    }

    pub(super) fn is_root(&self) -> bool {
        self.user == "root"
    }

    /// Who runs the app and owns its files.
    pub(super) fn owner(&self) -> &str {
        self.accounts.first().map_or("root", String::as_str)
    }

    pub(super) fn home_of(user: &str) -> String {
        if user == "root" { "/root".to_owned() } else { format!("/home/{user}") }
    }

    pub fn home(&self) -> String {
        Self::home_of(&self.user)
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn name(&self) -> &str {
        &self.company.app.name
    }

    /// Which keys of the visitor stand in `text`. The note has the number of the bearer token.
    pub fn keys_in(&self, text: &str) -> KeySet {
        let shown = self.keys.shown_in(text);
        if text.contains(&self.note) { shown.and(KeySet::BEARER) } else { shown }
    }

    /// Where the app lies, with its `.env` and `README.md`.
    pub fn app_folder(&self) -> &str {
        &self.app.folder
    }

    /// The other machines, with the login name that is known for each.
    pub(super) fn others(&self) -> [(&Machine, &'static str); 4] {
        let [db, vault, cluster] = self.remote_users;
        let c = &self.company;
        [(&c.db, db), (&c.vault, vault), (&c.cluster, cluster), (&c.cache, "root")]
    }

    /// Variables of a session in `cwd`.
    pub(super) fn environment(&self, cwd: &str, terminal: Option<String>) -> String {
        let (user, home) = (&self.user, self.home());
        let uid = self.uid_of(user).unwrap_or(0);
        let (from, port, to) = (self.address, self.port, self.company.app.address);
        let terminal = terminal.map_or(String::new(), |name| format!("SSH_TTY=/dev/{name}\nTERM=xterm-256color\n"));
        format!(
            "SHELL=/bin/bash\nPWD={cwd}\nLOGNAME={user}\nXDG_SESSION_TYPE=tty\nHOME={home}\n\
LANG=C.UTF-8\nSSH_CONNECTION={from} {port} {to} 22\nXDG_SESSION_CLASS=user\nUSER={user}\nSHLVL=1\n{terminal}\
XDG_RUNTIME_DIR=/run/user/{uid}\nSSH_CLIENT={from} {port} 22\n\
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\n\
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus\n"
        )
    }
}

/// 2024-12-19 09:44:17
const SAMPLE_LOGIN: u64 = 1_734_601_457;
/// When the commands of the sample run.
pub(super) const SAMPLE_NOW: Moment = Moment::at(SAMPLE_LOGIN + 137);

impl App {
    fn of(company: &Company, started: Moment) -> Self {
        let (service, name) = (company.service, &company.name);
        let folder = match company.number("app folder", 0, 5) {
            0 => format!("/srv/{service}"),
            1 => format!("/opt/{service}"),
            2 => format!("/opt/{name}/{service}"),
            3 => format!("/srv/{name}/{service}"),
            _ => format!("/var/www/{service}"),
        };
        let unit = match company.number("unit", 0, 4) {
            0 => service.to_owned(),
            1 => format!("{service}-api"),
            2 => format!("{name}-{service}"),
            _ => format!("{service}-web"),
        };
        let program = match company.number("program", 0, 4) {
            0 => format!("{service}-svc"),
            1 => format!("{service}d"),
            2 => format!("{service}-server"),
            _ => format!("{name}-{service}"),
        };
        let title = match company.number("title", 0, 4) {
            0 => format!("{service} service"),
            1 => format!("{service} API of {name}"),
            2 => format!("{name} {service} backend"),
            _ => format!("{service} web service ({name})"),
        };
        let port = company.choose("app port", [8_080, 8_000, 3_000, 5_000, 9_000, 8_081, 8_443]);
        Self { folder, unit, program, title, port, pid: 0, started }
    }
}
