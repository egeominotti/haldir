use super::ShellOutput;
use super::parser::err_output;

/// Which lines or bytes of a file are printed.
#[derive(Clone, Copy)]
enum Part {
    First(usize),
    Last(usize),
    /// All from this one on, counted from 1.
    From(usize),
    /// All but the last ones.
    AllBut(usize),
}

/// Command line of `head` or `tail`.
pub(super) struct SliceOptions<'a> {
    pub(super) prog: &'static str,
    part: Part,
    in_bytes: bool,
    /// Whether the name of each file is printed above its content.
    pub(super) headers: bool,
    /// Files to read; `-` stands for standard input.
    pub(super) targets: Vec<&'a str>,
}

impl<'a> SliceOptions<'a> {
    pub(super) fn parse(prog: &'static str, args: &'a [String]) -> Result<Self, ShellOutput> {
        let is_tail = prog == "tail";
        let mut options = Self {
            prog,
            part: if is_tail {
                Part::Last(10)
            } else {
                Part::First(10)
            },
            in_bytes: false,
            headers: false,
            targets: Vec::new(),
        };
        let usage = |problem: &str| {
            err_output(&format!(
                "{prog}: {problem}\nTry '{prog} --help' for more information.\n"
            ))
        };
        // Set by -v and -q; otherwise the number of files decides.
        let mut headers = None;
        let mut only_operands = false;
        let mut rest = args.iter().map(String::as_str);
        while let Some(arg) = rest.next() {
            let Some(option) = arg
                .strip_prefix('-')
                .filter(|o| !o.is_empty() && !only_operands)
            else {
                options.targets.push(arg);
                continue;
            };
            if option == "-" {
                only_operands = true;
                continue;
            }
            if let Some(long) = option.strip_prefix('-') {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                match name {
                    "lines" | "bytes" => {
                        let Some(value) = value.or_else(|| rest.next()) else {
                            return Err(usage(&format!("option '--{name}' requires an argument")));
                        };
                        options.set_part(name == "bytes", value)?;
                    }
                    "quiet" | "silent" => headers = Some(false),
                    "verbose" => headers = Some(true),
                    "follow" | "retry" if is_tail => {}
                    _ => return Err(usage(&format!("unrecognized option '{arg}'"))),
                }
                continue;
            }
            // The old form `-20`, which can be followed by letters.
            let mut letters = option.trim_start_matches(|c: char| c.is_ascii_digit());
            if letters.len() < option.len() {
                options.set_part(false, option.strip_suffix(letters).unwrap_or(option))?;
            }
            while let Some(letter) = letters.chars().next() {
                letters = letters.get(letter.len_utf8()..).unwrap_or("");
                match letter {
                    'n' | 'c' => {
                        let attached = (!letters.is_empty()).then_some(letters);
                        let Some(value) = attached.or_else(|| rest.next()) else {
                            return Err(usage(&format!(
                                "option requires an argument -- '{letter}'"
                            )));
                        };
                        options.set_part(letter == 'c', value)?;
                        letters = "";
                    }
                    'q' => headers = Some(false),
                    'v' => headers = Some(true),
                    // A session has no output after the command, so following a file ends at once.
                    'f' | 'F' if is_tail => {}
                    other => return Err(usage(&format!("invalid option -- '{other}'"))),
                }
            }
        }
        options.headers = headers.unwrap_or(options.targets.len() > 1);
        if options.targets.is_empty() {
            options.targets.push("-");
        }
        if matches!(options.part, Part::Last(0)) {
            // Nothing to print, not even names; `tail` does not open the files then.
            options.targets.clear();
        }
        Ok(options)
    }

    fn set_part(&mut self, in_bytes: bool, value: &str) -> Result<(), ShellOutput> {
        let prog = self.prog;
        let number = value.strip_prefix(['+', '-']).unwrap_or(value);
        let Some(count) = parse_count(number) else {
            let unit = if in_bytes { "bytes" } else { "lines" };
            return Err(err_output(&format!(
                "{prog}: invalid number of {unit}: '{value}'\n"
            )));
        };
        self.in_bytes = in_bytes;
        self.part = match (prog, value.chars().next()) {
            ("tail", Some('+')) => Part::From(count),
            ("tail", _) => Part::Last(count),
            (_, Some('-')) => Part::AllBut(count),
            _ => Part::First(count),
        };
        Ok(())
    }

    /// The part of `text` to print. A byte count never splits a character.
    pub(super) fn select<'t>(&self, text: &'t str) -> &'t str {
        let total = if self.in_bytes {
            text.len()
        } else {
            let newlines = text.bytes().filter(|byte| *byte == b'\n').count();
            newlines.saturating_add(usize::from(!text.is_empty() && !text.ends_with('\n')))
        };
        let (first, end) = match self.part {
            Part::First(count) => (0, count),
            Part::AllBut(count) => (0, total.saturating_sub(count)),
            Part::Last(count) => (total.saturating_sub(count), total),
            Part::From(number) => (number.saturating_sub(1), total),
        };
        let range = if self.in_bytes {
            text.ceil_char_boundary(first.min(total))..text.floor_char_boundary(end)
        } else {
            line_start(text, first)..line_start(text, end)
        };
        text.get(range).unwrap_or("")
    }
}

/// Byte offset at which line number `index`, counted from 0, starts.
fn line_start(text: &str, index: usize) -> usize {
    match index.checked_sub(1) {
        None => 0,
        Some(previous) => {
            let mut newlines = text.bytes().enumerate().filter(|(_, byte)| *byte == b'\n');
            let newline = newlines.nth(previous);
            newline.map_or(text.len(), |(at, _)| at.saturating_add(1))
        }
    }
}

/// Reads a count with an optional unit, such as `20`, `4K` or `1MB`.
fn parse_count(text: &str) -> Option<usize> {
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = text
        .strip_suffix(unit)
        .filter(|digits| !digits.is_empty())?;
    let factor = match unit {
        "" => 1,
        "b" => 512,
        "kB" => 1_000,
        "k" | "K" | "KiB" => 1 << 10,
        "MB" => 1_000_000,
        "M" | "MiB" => 1 << 20,
        "G" | "GiB" => 1 << 30,
        _ => return None,
    };
    // A number too large to represent means everything, as in coreutils.
    Some(digits.parse().unwrap_or(usize::MAX).saturating_mul(factor))
}
