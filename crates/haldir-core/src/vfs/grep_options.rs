use super::glob::Glob;
use super::regex::MatchOptions;
use super::regex_parse::Syntax;

const USAGE: &str =
    "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n";

/// Long options and the short option that means the same. `Z` stands for those without an effect
/// on what is printed here.
const LONG_OPTIONS: &[(&str, char)] = &[
    ("after-context", 'A'),
    ("basic-regexp", 'G'),
    ("before-context", 'B'),
    ("binary", 'Z'),
    ("binary-files", 'Z'),
    ("byte-offset", 'Z'),
    ("color", 'Z'),
    ("colour", 'Z'),
    ("context", 'C'),
    ("count", 'c'),
    ("dereference-recursive", 'r'),
    ("extended-regexp", 'E'),
    ("file", 'f'),
    ("files-with-matches", 'l'),
    ("files-without-match", 'L'),
    ("fixed-strings", 'F'),
    ("ignore-case", 'i'),
    ("invert-match", 'v'),
    ("line-buffered", 'Z'),
    ("line-number", 'n'),
    ("line-regexp", 'x'),
    ("max-count", 'm'),
    ("no-filename", 'h'),
    ("no-messages", 's'),
    ("null", 'Z'),
    ("only-matching", 'o'),
    ("perl-regexp", 'P'),
    ("quiet", 'q'),
    ("recursive", 'r'),
    ("regexp", 'e'),
    ("silent", 'q'),
    ("text", 'a'),
    ("with-filename", 'H'),
    ("word-regexp", 'w'),
];

/// Command line of `grep`.
pub(super) struct GrepOptions<'a> {
    pub(super) patterns: Vec<String>,
    pub(super) syntax: Syntax,
    pub(super) matching: MatchOptions,
    pub(super) invert: bool,
    pub(super) count: bool,
    /// Print only names of files that have a match, or that have none.
    pub(super) list_matching: Option<bool>,
    pub(super) quiet: bool,
    pub(super) no_messages: bool,
    pub(super) only_matching: bool,
    pub(super) line_numbers: bool,
    /// Print lines of binary files too, or pass over these files.
    pub(super) text: bool,
    pub(super) skip_binary: bool,
    pub(super) with_filename: Option<bool>,
    pub(super) recursive: bool,
    pub(super) max_count: usize,
    pub(super) before: Option<usize>,
    pub(super) after: Option<usize>,
    /// Lines of context on a side for which `before` or `after` is not given.
    pub(super) context: Option<usize>,
    pub(super) include: Vec<Glob>,
    pub(super) exclude: Vec<Glob>,
    pub(super) exclude_dir: Vec<Glob>,
    pub(super) operands: Vec<&'a str>,
}

impl<'a> GrepOptions<'a> {
    /// Reads the options; fails with the text for standard error.
    pub(super) fn parse(args: &'a [String]) -> Result<Self, String> {
        let mut options = Self {
            patterns: Vec::new(),
            syntax: Syntax::Basic,
            matching: MatchOptions::default(),
            invert: false,
            count: false,
            list_matching: None,
            quiet: false,
            no_messages: false,
            only_matching: false,
            line_numbers: false,
            text: false,
            skip_binary: false,
            with_filename: None,
            recursive: false,
            max_count: usize::MAX,
            before: None,
            after: None,
            context: None,
            include: Vec::new(),
            exclude: Vec::new(),
            exclude_dir: Vec::new(),
            operands: Vec::new(),
        };
        let mut only_operands = false;
        let mut rest = args.iter().map(String::as_str);
        while let Some(arg) = rest.next() {
            let Some(option) = arg
                .strip_prefix('-')
                .filter(|o| !o.is_empty() && !only_operands)
            else {
                options.operands.push(arg);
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
                let mut required = || {
                    value.or_else(|| rest.next()).ok_or_else(|| {
                        format!("grep: option '--{name}' requires an argument\n{USAGE}")
                    })
                };
                match name {
                    "include" => options.include.push(Glob::new(required()?)),
                    "exclude" => options.exclude.push(Glob::new(required()?)),
                    "exclude-dir" => options.exclude_dir.push(Glob::new(required()?)),
                    _ => match LONG_OPTIONS.iter().find(|(known, _)| *known == name) {
                        Some((_, letter)) if takes_value(*letter) => {
                            options.set_value(*letter, required()?)?;
                        }
                        Some((_, letter)) => options.set_flag(*letter)?,
                        None => return Err(format!("grep: unrecognized option '{arg}'\n{USAGE}")),
                    },
                }
                continue;
            }
            // The old form `-5` for five lines of context.
            let mut letters = option.trim_start_matches(|c: char| c.is_ascii_digit());
            if letters.len() < option.len() {
                options.set_value('C', option.strip_suffix(letters).unwrap_or(option))?;
            }
            while let Some(letter) = letters.chars().next() {
                letters = letters.get(letter.len_utf8()..).unwrap_or("");
                if takes_value(letter) {
                    let attached = (!letters.is_empty()).then_some(letters);
                    let value = attached.or_else(|| rest.next()).ok_or_else(|| {
                        format!("grep: option requires an argument -- '{letter}'\n{USAGE}")
                    })?;
                    options.set_value(letter, value)?;
                    letters = "";
                } else {
                    options.set_flag(letter)?;
                }
            }
        }
        if options.patterns.is_empty() {
            if options.operands.is_empty() {
                return Err(USAGE.to_owned());
            }
            let pattern = options.operands.remove(0);
            options.patterns = pattern.split('\n').map(str::to_owned).collect();
        }
        Ok(options)
    }

    fn set_flag(&mut self, letter: char) -> Result<(), String> {
        match letter {
            'i' | 'y' => self.matching.ignore_case = true,
            'w' => self.matching.whole_word = true,
            'x' => self.matching.whole_line = true,
            'n' => self.line_numbers = true,
            'r' | 'R' => self.recursive = true,
            'v' => self.invert = true,
            'c' => self.count = true,
            'l' => self.list_matching = Some(true),
            'L' => self.list_matching = Some(false),
            'q' => self.quiet = true,
            's' => self.no_messages = true,
            'h' => self.with_filename = Some(false),
            'H' => self.with_filename = Some(true),
            'o' => self.only_matching = true,
            'E' => self.syntax = Syntax::Extended,
            'F' => self.syntax = Syntax::Fixed,
            'G' => self.syntax = Syntax::Basic,
            'P' => self.syntax = Syntax::Perl,
            'a' => self.text = true,
            'I' => self.skip_binary = true,
            'b' | 'T' | 'u' | 'U' | 'z' | 'Z' => {}
            other => return Err(format!("grep: invalid option -- '{other}'\n{USAGE}")),
        }
        Ok(())
    }

    fn set_value(&mut self, letter: char, value: &str) -> Result<(), String> {
        let number = || {
            let is_number = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            is_number.then(|| value.parse().unwrap_or(usize::MAX))
        };
        let context =
            || number().ok_or_else(|| format!("grep: {value}: invalid context length argument\n"));
        match letter {
            'e' => self.patterns.extend(value.split('\n').map(str::to_owned)),
            'm' => self.max_count = number().ok_or("grep: invalid max count\n")?,
            'A' => self.after = Some(context()?),
            'B' => self.before = Some(context()?),
            'C' => self.context = Some(context()?),
            // Pattern files are not supported.
            'f' => return Err(format!("grep: {value}: No such file or directory\n")),
            _ => {}
        }
        Ok(())
    }
}

const fn takes_value(letter: char) -> bool {
    matches!(letter, 'e' | 'f' | 'm' | 'A' | 'B' | 'C' | 'd' | 'D')
}
