//! The accounts of the fake machine: `/etc/passwd`, `/etc/shadow` and the numbers of users.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use super::host::{DAY, ShellHost};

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

/// Name, user and group id of an account of the system.
fn system_account(name: &str) -> Option<(usize, usize)> {
    let line = SYSTEM_ACCOUNTS.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(":x:"))?;
    let mut ids = line.split(':').map(str::parse);
    Some((ids.next()?.ok()?, ids.next()?.ok()?))
}

impl ShellHost {
    /// All but the accounts of the system, with the user ids from 1000 on.
    fn people(&self) -> impl Iterator<Item = (usize, &str)> {
        let names = self.accounts.iter().map(String::as_str).filter(|name| system_account(name).is_none());
        names.enumerate().map(|(at, name)| (at + 1_000, name))
    }

    pub(super) fn uid_of(&self, user: &str) -> Option<usize> {
        let own = || self.people().find(|(_, name)| *name == user).map(|(id, _)| id);
        system_account(user).map(|(id, _)| id).or_else(own)
    }

    /// The home of any user in `/etc/passwd`.
    pub(super) fn known_home(&self, user: &str) -> Option<String> {
        if user == "root" || self.accounts.iter().any(|name| name == user) {
            return Some(Self::home_of(user));
        }
        let line = SYSTEM_ACCOUNTS.lines().find(|line| line.split(':').next() == Some(user))?;
        line.split(':').nth(5).map(str::to_owned)
    }

    /// Number and name of the groups of `user`, the first one first. Whoever can log in may read the
    /// logs and use `sudo`.
    pub(super) fn groups_of(&self, user: &str) -> Vec<(usize, String)> {
        let is_login = self.accounts.iter().any(|name| name == user);
        let own = match system_account(user) {
            Some((id, 65_534)) if id != 65_534 && !is_login => (65_534, "nogroup".to_owned()),
            Some((id, group)) => (if is_login { id } else { group }, user.to_owned()),
            None => (self.uid_of(user).unwrap_or(0), user.to_owned()),
        };
        let mut groups = vec![own];
        if is_login {
            groups.extend([(4, "adm".to_owned()), (27, "sudo".to_owned())]);
        }
        groups
    }
}

pub(super) fn passwd(host: &ShellHost) -> String {
    let mut text = String::with_capacity(2_048);
    for line in SYSTEM_ACCOUNTS.lines() {
        let mut parts = line.split(':');
        let (name, id) = (parts.next().unwrap_or(""), parts.nth(1).unwrap_or(""));
        let _ = if host.accounts.iter().any(|account| account == name) {
            // Somebody lets people in with it, so it has a home and a shell here.
            writeln!(text, "{name}:x:{id}:{id}:{name}:/home/{name}:/bin/bash")
        } else {
            writeln!(text, "{line}")
        };
    }
    for (id, name) in host.people() {
        let full_name = if name == "ubuntu" { "Ubuntu" } else { ",,," };
        let _ = writeln!(text, "{name}:x:{id}:{id}:{full_name}:/home/{name}:/bin/bash");
    }
    text
}

/// The passwords belong to nobody. They follow from the secret of the node, so that no two nodes have
/// the same and nobody can tell them from others.
pub(super) fn shadow(host: &ShellHost) -> String {
    let day = host.installed.secs() / DAY;
    let password = |name: &str| {
        let part = |what: &str, len| STANDARD_NO_PAD.encode(host.company.bytes(&format!("{what} of {name}"), len)).replace('+', ".");
        format!("$y$j9T${}${}", part("salt", 16), part("password", 32))
    };
    let mut text = String::with_capacity(1_536);
    let mut is_package = false;
    for name in SYSTEM_ACCOUNTS.lines().filter_map(|line| line.split(':').next()) {
        let _ = if name == "root" || host.accounts.iter().any(|account| account == name) {
            writeln!(text, "{name}:{}:{day}:0:99999:7:::", password(name))
        } else if is_package {
            // What a package has created.
            writeln!(text, "{name}:{}:{day}::::::", if name.starts_with("systemd-") || name == "polkitd" { "!*" } else { "!" })
        } else {
            writeln!(text, "{name}:*:{day}:0:99999:7:::")
        };
        is_package |= name == "nobody";
    }
    for (_, name) in host.people() {
        let _ = writeln!(text, "{name}:{}:{day}:0:99999:7:::", password(name));
    }
    text
}
