use super::glob::Glob;
use crate::Moment;

/// A number as `find` takes it: `+n` means more than n, `-n` less than n.
#[derive(Clone, Copy)]
pub(super) struct Count {
    sign: Option<char>,
    value: usize,
}

impl Count {
    fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
        let is_number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| Self {
            sign: text.chars().next().filter(|c| !c.is_ascii_digit()),
            value: digits.parse().unwrap_or(usize::MAX),
        })
    }

    pub(super) fn parse_unsigned(text: &str) -> Option<usize> {
        Self::parse(text)
            .filter(|count| count.sign.is_none())
            .map(|count| count.value)
    }

    pub(super) fn holds(self, actual: usize) -> bool {
        match self.sign {
            Some('+') => actual > self.value,
            Some(_) => actual < self.value,
            None => actual == self.value,
        }
    }
}

pub(super) enum Expr {
    Constant(bool),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    /// Pattern, and whether case is ignored.
    Name(Glob, bool),
    Path(Glob, bool),
    /// Letters of the accepted file types.
    Type(String),
    Size(Count, usize),
    Empty,
    Owner(Count),
    /// Age in these units of seconds, and whether a part of a unit counts as a whole one.
    Age(Count, u64, bool),
    Newer(Moment),
    PermExact(u16),
    /// All of these bits are set.
    PermAll(u16),
    /// One of these bits is set, or none is asked for.
    PermAny(u16),
    /// The session user has this permission: 4 to read, 2 to write, 1 to execute.
    Access(u16),
    Prune,
    Print(char),
    /// Print a line like `ls -l`.
    List,
    Quit,
    Delete,
    Exec(Vec<String>),
    /// Like `Exec`, but once for all files; the number identifies the list of files.
    ExecBatch(usize),
}

impl Expr {
    /// Reads a test that has a value, on a machine where `uid_of` knows the users. Fails with the
    /// message for a value it does not accept.
    pub(super) fn parse_test(name: &str, value: &str, uid_of: impl Fn(&str) -> Option<usize>) -> Result<Self, String> {
        let pattern = |fold: bool| {
            Glob::new(&if fold {
                value.to_lowercase()
            } else {
                value.to_owned()
            })
        };
        Ok(match name {
            "-name" => Self::Name(pattern(false), false),
            "-iname" => Self::Name(pattern(true), true),
            "-path" | "-wholename" => Self::Path(pattern(false), false),
            "-ipath" | "-iwholename" => Self::Path(pattern(true), true),
            "-type" => match value
                .split(',')
                .find(|t| t.len() != 1 || !"bcdDflps".contains(*t))
            {
                None => Self::Type(value.to_owned()),
                Some("") => {
                    return Err("Arguments to -type should contain at least one letter".to_owned());
                }
                Some(unknown) => return Err(format!("Unknown argument to -type: {unknown}")),
            },
            "-size" => {
                let number = value.trim_end_matches(|c: char| !c.is_ascii_digit());
                let suffix = value.strip_prefix(number).unwrap_or("");
                let unit = [
                    ("", 512),
                    ("b", 512),
                    ("c", 1),
                    ("w", 2),
                    ("k", 1 << 10),
                    ("M", 1 << 20),
                    ("G", 1 << 30),
                ];
                let unit = unit
                    .iter()
                    .find(|(name, _)| *name == suffix)
                    .map(|(_, bytes)| *bytes);
                match (Count::parse(number), unit) {
                    (Some(count), Some(unit)) => Self::Size(count, unit),
                    _ => {
                        return Err(format!(
                            "invalid -size type `{}'",
                            suffix.chars().next_back().unwrap_or(' ')
                        ));
                    }
                }
            }
            "-perm" => {
                let bits = value.strip_prefix(['-', '/']).unwrap_or(value);
                let mode = parse_mode(bits).ok_or_else(|| format!("invalid mode '{value}'"))?;
                match value.chars().next() {
                    Some('-') => Self::PermAll(mode),
                    Some('/') => Self::PermAny(mode),
                    _ => Self::PermExact(mode),
                }
            }
            "-user" | "-group" => {
                let id = uid_of(value);
                let number = value.parse().ok().filter(|_| !value.starts_with('+'));
                let Some(id) = id.or(number) else {
                    let what = if name == "-user" {
                        "user name or UID"
                    } else {
                        "group name or GID"
                    };
                    return Err(format!("invalid {what} argument to {name}: '{value}'"));
                };
                Self::Owner(Count {
                    sign: None,
                    value: id,
                })
            }
            "-uid" | "-gid" => Self::Owner(
                Count::parse(value)
                    .ok_or_else(|| format!("non-numeric argument to {name}: '{value}'"))?,
            ),
            _ => {
                let age = Count::parse(value)
                    .ok_or_else(|| format!("invalid argument `{value}' to `{name}'"))?;
                let in_minutes = name.ends_with("min");
                // Five seconds are less than one minute, but more than none.
                Self::Age(age, if in_minutes { 60 } else { 86_400 }, in_minutes && age.sign != Some('-'))
            }
        })
    }
}

/// Reads permission bits, octal such as `4000` or symbolic such as `u=s,o+w`.
fn parse_mode(text: &str) -> Option<u16> {
    if text.starts_with(|c: char| c.is_ascii_digit()) {
        return u16::from_str_radix(text, 8)
            .ok()
            .filter(|mode| *mode <= 0o7777);
    }
    let mut mode = 0u16;
    for clause in text.split(',') {
        let (who, permissions) = clause.split_once(['=', '+'])?;
        let mut classes = 0u16;
        for class in who.chars() {
            classes |= match class {
                'u' => 0o4700,
                'g' => 0o2070,
                'o' => 0o1007,
                'a' => 0o7777,
                _ => return None,
            };
        }
        if who.is_empty() {
            classes = 0o7777;
        }
        for permission in permissions.chars() {
            mode |= classes
                & match permission {
                    'r' => 0o444,
                    'w' => 0o222,
                    'x' => 0o111,
                    's' => 0o6000,
                    't' => 0o1000,
                    _ => return None,
                };
        }
    }
    Some(mode)
}
