//! Who may log in. A server that lets everybody in is known by that, and so is one that nobody gets into:
//! the first common password that a visitor tries is right, and afterwards it is the only one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

const MAX_REMEMBERED: usize = 4096;
/// What every list of passwords begins with. The name of the user is tried too.
const COMMON: [&str; 21] = [
    "root", "toor", "admin", "password", "123456", "12345678", "123456789", "1234", "12345", "qwerty", "mysql",
    "postgres", "password123", "admin123", "P@ssw0rd", "root123", "changeme", "111111", "000000", "test", "secret",
];

type Right = HashMap<(IpAddr, &'static str), (String, String)>;

#[derive(Default)]
pub(crate) struct Logins {
    /// The right password of a visitor for a service, and the user that it belongs to.
    right: Mutex<Right>,
}

/// One attempt. `proves` says whether the client showed that it knows a password.
pub(crate) struct Attempt<'a> {
    pub(crate) visitor: IpAddr,
    pub(crate) service: &'static str,
    pub(crate) user: &'a str,
    /// Users that exist.
    pub(crate) users: &'a [&'a str],
    /// The user of the app, whose password is the API key that this visitor finds in the other decoys.
    pub(crate) app: (&'a str, &'a str),
    pub(crate) without_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Login {
    Refused,
    /// With this guess.
    Guessed(String),
    /// With the key that Haldir gave to this visitor.
    WithKey,
}

impl Logins {
    pub(crate) fn check(&self, attempt: &Attempt<'_>, proves: impl Fn(&str) -> bool) -> Login {
        if attempt.user == attempt.app.0 && proves(attempt.app.1) {
            return Login::WithKey;
        }
        if !attempt.users.contains(&attempt.user) {
            return Login::Refused;
        }
        let empty = attempt.without_password.then_some("");
        let known = COMMON.into_iter().chain(empty).chain((!attempt.user.is_empty()).then_some(attempt.user));
        let Some(password) = known.into_iter().find(|password| proves(password)) else { return Login::Refused };
        let mut right = self.right.lock().unwrap_or_else(|e| e.into_inner());
        let place = (attempt.visitor, attempt.service);
        if let Some((user, known)) = right.get(&place) {
            return if user == attempt.user && known == password { Login::Guessed(password.to_owned()) } else { Login::Refused };
        }
        if right.len() >= MAX_REMEMBERED && let Some(any) = right.keys().next().copied() {
            right.remove(&any);
        }
        right.insert(place, (attempt.user.to_owned(), password.to_owned()));
        Login::Guessed(password.to_owned())
    }
}
