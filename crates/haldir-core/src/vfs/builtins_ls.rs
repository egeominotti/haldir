use super::access::{PASSWORDS, READ};
use super::budget::ScanBudget;
use super::metadata::Metadata;
use super::overlay::EffectiveKind;
use super::parser::push_bounded;
use super::path::{parent_path, path_below};
use super::tree::list_children;
use super::types::PERMISSION_DENIED;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

/// Short options of GNU ls. Those without a field in [`Options`] change nothing here.
const SHORT_OPTIONS: &str = "aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1";
/// Long options of GNU ls without an effect here.
const OTHER_LONG_OPTIONS: &[&str] = &[
    "author", "block-size", "classify", "color", "context", "dereference", "escape", "file-type",
    "format", "full-time", "group-directories-first", "hide", "hyperlink", "ignore",
    "ignore-backups", "indicator-style", "inode", "kibibytes", "literal", "no-group",
    "numeric-uid-gid", "quote-name", "quoting-style", "show-control-chars", "si", "size", "sort",
    "time", "time-style", "width", "zero",
];

#[derive(Default)]
struct Options {
    all: bool,
    almost_all: bool,
    directory: bool,
    long: bool,
    human: bool,
    reverse: bool,
    by_size: bool,
    by_time: bool,
    recursive: bool,
}

struct Entry {
    name: String,
    path: String,
    kind: EffectiveKind,
}

impl Options {
    /// Reads the options; returns the operands, or the error text for an unknown option.
    fn parse(args: &[String]) -> Result<(Self, Vec<&str>), String> {
        let mut options = Self::default();
        let mut operands = Vec::new();
        let mut only_operands = false;
        for arg in args {
            let letters = match arg.strip_prefix('-') {
                Some("-") if !only_operands => {
                    only_operands = true;
                    continue;
                }
                Some(long) if !only_operands && long.starts_with('-') => match long {
                    "-all" => "a",
                    "-almost-all" => "A",
                    "-directory" => "d",
                    "-human-readable" => "h",
                    "-recursive" => "R",
                    "-reverse" => "r",
                    "-sort=size" => "S",
                    _ => {
                        let name = long.trim_start_matches('-').split('=').next().unwrap_or("");
                        if !OTHER_LONG_OPTIONS.contains(&name) {
                            return Err(format!(
                                "ls: unrecognized option '{arg}'\nTry 'ls --help' for more information.\n"
                            ));
                        }
                        ""
                    }
                },
                Some(letters) if !only_operands && !letters.is_empty() => letters,
                _ => {
                    operands.push(arg.as_str());
                    continue;
                }
            };
            for letter in letters.chars() {
                match letter {
                    'a' | 'f' => options.all = true,
                    'A' => (options.all, options.almost_all) = (false, true),
                    'd' => options.directory = true,
                    'l' | 'g' | 'n' | 'o' => options.long = true,
                    'h' => options.human = true,
                    'r' => options.reverse = true,
                    'S' => options.by_size = true,
                    't' => options.by_time = true,
                    'R' => options.recursive = true,
                    other if SHORT_OPTIONS.contains(other) => {}
                    other => {
                        return Err(format!(
                            "ls: invalid option -- '{other}'\nTry 'ls --help' for more information.\n"
                        ));
                    }
                }
            }
        }
        Ok((options, operands))
    }
}

impl VirtualFs {
    pub(super) fn cmd_ls(&self, cwd: &str, args: &[String], budget: &mut ScanBudget) -> ShellOutput {
        let mut out = ShellOutput { stdout: String::new(), stderr: String::new(), exit_code: 0 };
        let (options, mut operands) = match Options::parse(args) {
            Ok(parsed) => parsed,
            Err(message) => return ShellOutput { stderr: message, exit_code: 2, ..out },
        };
        if operands.is_empty() {
            operands.push(".");
        }
        let with_headers = operands.len() > 1 || options.recursive;

        let mut files = Vec::new();
        let mut dirs = Vec::new();
        for raw in operands {
            let found = match self.resolve(cwd, raw) {
                // An error loses only its path on the way out, a list would be held back as a whole.
                Ok(_) if raw.ends_with(PASSWORDS) => Err(PERMISSION_DENIED),
                found => found,
            };
            match found {
                Ok((path, _)) if !budget.visit(&path) => break,
                Ok((path, kind)) => {
                    let entry = Entry { name: raw.to_owned(), path, kind };
                    let is_listed = kind == EffectiveKind::Dir && !options.directory;
                    if is_listed { dirs.push(entry) } else { files.push(entry) }
                }
                Err(errno) => {
                    let message = format!("ls: cannot access '{raw}': {errno}\n");
                    let _ = push_bounded(&mut out.stderr, &message, MAX_SHELL_OUTPUT_BYTES);
                    out.exit_code = 2;
                }
            }
        }
        if !files.is_empty() {
            self.print_entries(files, &options, false, &mut out.stdout);
        }
        // Next directory last, so that `-R` can put subdirectories before the others.
        dirs.sort_by(|a, b| b.name.cmp(&a.name));
        if options.reverse {
            dirs.reverse();
        }
        while let Some(dir) = dirs.pop() {
            if budget.is_spent() || out.stdout.len() >= MAX_SHELL_OUTPUT_BYTES {
                break;
            }
            if !self.may(&dir.path, dir.kind, READ) {
                let message = format!("ls: cannot open directory '{}': {PERMISSION_DENIED}\n", dir.name);
                let _ = push_bounded(&mut out.stderr, &message, MAX_SHELL_OUTPUT_BYTES);
                out.exit_code = 2;
                continue;
            }
            if with_headers {
                let gap = if out.stdout.is_empty() { "" } else { "\n" };
                let header = format!("{gap}{}:\n", dir.name);
                let _ = push_bounded(&mut out.stdout, &header, MAX_SHELL_OUTPUT_BYTES);
            }
            let mut entries: Vec<Entry> = list_children(&self.base, &self.overlay, &dir.path, budget)
                .into_iter()
                .filter(|(name, _)| options.all || options.almost_all || !name.starts_with('.'))
                .map(|(name, kind)| Entry { path: path_below(&dir.path, &dir.path, &name), name, kind })
                .collect();
            if options.recursive {
                let below = entries.iter().filter(|entry| entry.kind == EffectiveKind::Dir);
                // The name of the directory as typed can be longer than its path.
                let mut below: Vec<Entry> = below
                    .take_while(|entry| budget.spend(dir.name.len().saturating_add(entry.path.len())))
                    .map(|entry| Entry {
                        name: path_below(&dir.name, &dir.path, &entry.path),
                        path: entry.path.clone(),
                        kind: entry.kind,
                    })
                    .collect();
                if !options.reverse {
                    below.reverse();
                }
                dirs.append(&mut below);
            }
            if options.all {
                for (name, path) in [(".", dir.path.as_str()), ("..", parent_path(&dir.path))] {
                    entries.push(Entry { name: name.to_owned(), path: path.to_owned(), kind: dir.kind });
                }
            }
            self.print_entries(entries, &options, true, &mut out.stdout);
        }
        out
    }

    fn print_entries(&self, mut entries: Vec<Entry>, options: &Options, total: bool, out: &mut String) {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut rows: Vec<(Entry, Metadata<'_>)> = entries
            .into_iter()
            .map(|entry| {
                let metadata = self.metadata(&entry.path, entry.kind);
                (entry, metadata)
            })
            .collect();
        if options.by_size {
            rows.sort_by_key(|(_, meta)| std::cmp::Reverse(meta.size));
        } else if options.by_time {
            rows.sort_by_cached_key(|(entry, _)| std::cmp::Reverse(self.changed(&entry.path)));
        }
        if options.reverse {
            rows.reverse();
        }
        let size_text = |size: usize| if options.human { human_size(size) } else { size.to_string() };
        let mut lines = Vec::with_capacity(rows.len());
        if options.long && total {
            let used = rows.iter().map(|(_, meta)| meta.size.div_ceil(4096).saturating_mul(4));
            let used = used.fold(0usize, usize::saturating_add);
            let text = if options.human { human_size(used.saturating_mul(1024)) } else { used.to_string() };
            lines.push(format!("total {text}\n"));
        }
        let sizes: Vec<String> = rows
            .iter()
            .map(|(_, meta)| meta.device.map_or_else(|| size_text(meta.size), str::to_owned))
            .collect();
        let size_width = sizes.iter().map(String::len).max().unwrap_or(0);
        let owner_width = rows.iter().map(|(_, meta)| meta.owner.len()).max().unwrap_or(0);
        let group_width = rows.iter().map(|(_, meta)| meta.group.len()).max().unwrap_or(0);
        for ((entry, meta), size) in rows.iter().zip(&sizes) {
            let name = &entry.name;
            if !options.long {
                lines.push(format!("{name}\n"));
                continue;
            }
            let (mode, links) = mode_and_links(entry.kind, meta);
            let (owner, group, changed) = (meta.owner, meta.group, self.changed(&entry.path).listed(self.now));
            lines.push(format!(
                "{mode} {links} {owner:<owner_width$} {group:<group_width$} \
                 {size:>size_width$} {changed} {name}\n"
            ));
        }
        for line in lines {
            if !push_bounded(out, &line, MAX_SHELL_OUTPUT_BYTES) {
                break;
            }
        }
    }
    /// The line `find -ls` prints for `path`, which is shown as `shown`.
    pub(super) fn find_ls_line(&self, path: &str, shown: &str, kind: EffectiveKind) -> String {
        let meta = self.metadata(path, kind);
        let inode = path.bytes().fold(131_072_usize, |sum, b| (sum * 31 + usize::from(b)) % 1_048_573);
        let blocks = meta.size.div_ceil(4096).saturating_mul(4);
        let (mode, links) = mode_and_links(kind, &meta);
        let (owner, group) = (meta.owner, meta.group);
        let size = match meta.device.and_then(|numbers| numbers.split_once(", ")) {
            Some((major, minor)) => format!("{major:>3}, {minor:>3}"),
            None => meta.size.to_string(),
        };
        let changed = self.changed(path).listed(self.now);
        format!("{inode:>9} {blocks:>6} {mode} {links:>3} {owner:<8} {group:<8} {size:>8} {changed} {shown}")
    }
}

/// File type and permissions such as `drwxr-xr-x`, and the number of links.
fn mode_and_links(kind: EffectiveKind, meta: &Metadata<'_>) -> (String, usize) {
    let (file_type, links) = match kind {
        EffectiveKind::Dir => ('d', 2),
        EffectiveKind::File if meta.device.is_some() => ('c', 1),
        EffectiveKind::File => ('-', 1),
    };
    (format!("{file_type}{}", mode_text(meta.mode)), links)
}

/// Permission bits as `rwxr-xr-x`, with `s` and `t` for the special bits.
fn mode_text(mode: u16) -> String {
    let mut text = String::with_capacity(9);
    for (shift, special_bit, special) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let bits = mode >> shift;
        text.push(if bits & 4 != 0 { 'r' } else { '-' });
        text.push(if bits & 2 != 0 { 'w' } else { '-' });
        text.push(match (bits & 1 != 0, mode & special_bit != 0) {
            (true, true) => special,
            (false, true) => special.to_ascii_uppercase(),
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    text
}

/// Size as `ls -h` prints it: rounded up, with one decimal below 10.
fn human_size(size: usize) -> String {
    let (unit, suffix) = match size {
        0..1024 => return size.to_string(),
        1024..1_048_576 => (1024, 'K'),
        _ => (1_048_576, 'M'),
    };
    let tenths = size.saturating_mul(10).div_ceil(unit);
    if tenths < 100 {
        format!("{}.{}{suffix}", tenths / 10, tenths % 10)
    } else {
        format!("{}{suffix}", size.div_ceil(unit))
    }
}
