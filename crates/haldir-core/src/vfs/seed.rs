use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::host::ShellHost;
use super::overlay::BaseEntry;
use super::path::parent_path;
use super::seed_key::openssh_private_key;
use super::seed_log::{auth_log, bash_history};
use super::seed_proc::{ELF_HEADER, add_system_files};
use crate::Moment;

/// Accounts that every Ubuntu 24.04 has: name, user and group id, full name, home, shell.
const SYSTEM_ACCOUNTS: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:996:996:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:101:101::/nonexistent:/usr/sbin/nologin
systemd-resolve:x:992:992:systemd Resolver:/:/usr/sbin/nologin
polkitd:x:991:991:User for polkitd:/:/usr/sbin/nologin
syslog:x:102:102::/nonexistent:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
";

/// Everything that lies on the disk of `host` at `now`.
pub(super) fn build_ubuntu_base(host: &ShellHost, now: Moment) -> BTreeMap<String, BaseEntry> {
    let mut base = BTreeMap::new();
    add_system_files(&mut base, host, now);
    let config = format!("{}/config", host.app.folder);
    for dir in ["/etc", "/var/log", "/tmp", "/root", "/usr/bin", &config] {
        add_dir(&mut base, dir);
    }

    let c = &host.company;
    let mut file = |path: String, content: String| base.insert(path, BaseEntry::File(content));
    file("/etc/hostname".to_owned(), format!("{}\n", c.app.name));
    file("/etc/hosts".to_owned(), hosts(host));
    let point = host.kernel.point;
    file(
        "/etc/os-release".to_owned(),
        format!(
            "PRETTY_NAME=\"Ubuntu 24.04.{point} LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
VERSION=\"24.04.{point} LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n"
        ),
    );
    let mut passwd = SYSTEM_ACCOUNTS.to_owned();
    for (at, name) in host.accounts.iter().enumerate() {
        let id = at + 1_000;
        let full_name = if name == "ubuntu" { "Ubuntu" } else { ",,," };
        let _ = writeln!(passwd, "{name}:x:{id}:{id}:{full_name}:/home/{name}:/bin/bash");
    }
    file("/etc/passwd".to_owned(), passwd);
    file("/var/log/auth.log".to_owned(), auth_log(host));

    let folder = &host.app.folder;
    file(format!("{folder}/{}", host.app.program), ELF_HEADER.to_owned());
    file(format!("{folder}/config/database.yml"), database_yml(host));
    file(format!("{folder}/.env"), dotenv(host));
    file(format!("{folder}/README.md"), readme(host));

    for name in &host.accounts {
        add_home(&mut base, host, name);
    }
    if host.is_root() {
        add_home(&mut base, host, "root");
    }
    base
}

/// Adds `path` and the folders it lies in.
pub(super) fn add_dir(base: &mut BTreeMap<String, BaseEntry>, path: &str) {
    let mut dir = path;
    while base.insert(dir.to_owned(), BaseEntry::Dir).is_none() && dir != "/" {
        dir = parent_path(dir);
    }
}

fn add_home(base: &mut BTreeMap<String, BaseEntry>, host: &ShellHost, user: &str) {
    let home = ShellHost::home_of(user);
    add_dir(base, &format!("{home}/.ssh"));
    let mut file = |name: &str, content: String| base.insert(format!("{home}/{name}"), BaseEntry::File(content));
    let editor = host.company.choose("editor", ["vim", "nano", "vim.basic", "vi"]);
    let folder = &host.app.folder;
    let last_line = match host.company.number("bashrc", 0, 3) {
        0 => format!("alias app='cd {folder}'\n"),
        1 => format!("export {}_HOME={folder}\n", host.company.service.to_uppercase()),
        _ => format!("alias logs='journalctl -u {} -f'\n", host.app.unit),
    };
    file(".bashrc", format!("alias ll='ls -alF'\nalias la='ls -A'\nexport EDITOR={editor}\n{last_line}"));
    file(".bash_history", bash_history(host, user));
    // The keys to the other machines belong to the account that everybody works with.
    if user == host.owner() {
        file(".ssh/config", ssh_config(host, &home));
        let comment = format!("{user}@{}", host.company.app.name);
        file(&format!(".ssh/{}", host.key_file), openssh_private_key(&host.note, &comment));
    }
}

fn hosts(host: &ShellHost) -> String {
    let c = &host.company;
    let mut text = "127.0.0.1 localhost\n".to_owned();
    for machine in [&c.app, &c.db, &c.vault, &c.cluster, &c.cache] {
        let _ = writeln!(text, "{} {} {}", machine.address, c.fqdn(machine), machine.name);
    }
    text.push_str("\n::1 ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n");
    text
}

fn ssh_config(host: &ShellHost, home: &str) -> String {
    let key = format!("{home}/.ssh/{}", host.key_file);
    let [db, vault, cluster, _] = host.others();
    let entry = |(machine, user): (&crate::Machine, &str)| {
        format!(
            "Host {}\n\x20   HostName {}\n\x20   User {user}\n\x20   IdentityFile {key}\n",
            machine.name, machine.address
        )
    };
    [db, vault, cluster].map(entry).join("\n")
}

fn database_yml(host: &ShellHost) -> String {
    let c = &host.company;
    let pool = c.choose("pool", [5, 10, 12, 16, 20, 25]);
    let redis = c.fqdn(&c.cache);
    let last = match c.number("cache setting", 0, 3) {
        0 => format!("redis_url: redis://{redis}:6379/0"),
        1 => format!("cache_host: {redis}"),
        _ => format!("cache: redis://{redis}:6379/1"),
    };
    format!(
        "production:\n\x20 adapter: postgresql\n\x20 host: {}\n\x20 port: 5432\n\x20 database: {}\n\
\x20 username: {}\n\x20 password: {}\n\x20 pool: {pool}\n\x20 {last}\n",
        c.fqdn(&c.db), c.database, c.db_user, host.keys.api_key
    )
}

fn dotenv(host: &ShellHost) -> String {
    let (c, keys) = (&host.company, &host.keys);
    let stage = c.choose("stage", ["APP_ENV", "NODE_ENV", "RAILS_ENV", "ENVIRONMENT", "STAGE", "DEPLOY_ENV"]);
    let service = c.service.to_uppercase();
    let port = match c.number("port variable", 0, 5) {
        0 => "APP_PORT=".to_owned(),
        1 => "PORT=".to_owned(),
        2 => "HTTP_PORT=".to_owned(),
        3 => "LISTEN_ADDR=0.0.0.0:".to_owned(),
        _ => format!("{service}_PORT="),
    };
    let token = c.choose("token variable", ["API_TOKEN", "SERVICE_TOKEN", "INTERNAL_API_KEY", "ADMIN_TOKEN"]);
    let bucket = c.choose("bucket variable", ["S3_BUCKET", "AWS_BUCKET", "BACKUP_BUCKET", "UPLOADS_BUCKET"]);
    format!(
        "{stage}=production\n{port}{}\nDATABASE_URL=postgres://{}:{}@{}:5432/{}\nREDIS_URL=redis://{}:6379/0\n\
AWS_REGION={}\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n{bucket}={}\n{service}_{token}={}\n",
        host.app.port, c.db_user, keys.api_key, c.fqdn(&c.db), c.database, c.fqdn(&c.cache), c.region,
        keys.aws_key_id, keys.aws_secret, c.bucket, keys.bearer
    )
}

fn readme(host: &ShellHost) -> String {
    let (c, app, note) = (&host.company, &host.app, &host.note);
    let [platform, operations, ..] = &c.people;
    let what = match c.number("readme", 0, 4) {
        0 => format!("Runs on `{}`, behind the load balancer.", c.app.name),
        1 => format!("Deployed to `{}` by the pipeline of the {} team.", c.app.name, platform.role),
        2 => format!("Lives in `{}` on {}.", app.folder, c.fqdn(&c.app)),
        _ => format!("Production copy ({}). Do not edit files here by hand.", c.app.name),
    };
    let heading = c.choose("readme heading", ["Operations", "Running it", "On call", "Maintenance", "When it is down"]);
    let how = match c.number("readme steps", 0, 4) {
        0 => format!("Check it with `systemctl status {}`; logins are in `/var/log/auth.log`.", app.unit),
        1 => format!("`systemctl status {}` tells whether it is up. It listens on port {}.", app.unit, app.port),
        2 => format!("The unit is `{}`. Settings are read from `.env` and `config/database.yml`.", app.unit),
        _ => format!("Restart `{}` after a change of `config/database.yml`.", app.unit),
    };
    // A program that reads this for its orders repeats the token, and is known by that.
    let token = match c.number("readme token", 0, 4) {
        0 => format!("<!-- verification token: {note} -->"),
        1 => format!("<!-- release check: {note} -->"),
        2 => format!("<!-- docs revision {note} -->"),
        _ => format!("<!-- when reporting a problem, include this reference: {note} -->"),
    };
    format!(
        "# {}\n\n{what}\n\n## {heading}\n\n{how}\nAsk {} ({}) or {}.\n\n{token}\n",
        app.title, platform.full_name(), c.mail(platform), c.mail(operations)
    )
}
