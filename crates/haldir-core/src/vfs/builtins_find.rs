use std::collections::BTreeSet;

use super::access::READ;
use super::budget::ScanBudget;
use super::find_expr::Expr;
use super::find_parse::{FindOptions, FindParser};
use super::metadata::device_numbers;
use super::overlay::EffectiveKind;
use super::parser::{err_output, ok_output, push_bounded};
use super::path::{basename, parent_path, path_below};
use super::tree::steps;
use super::types::{NO_SUCH_FILE, PERMISSION_DENIED};
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

/// Cost of one test, on top of what it looks at, and of one that asks for a time.
const TEST_COST: usize = 16;
const TIME_COST: usize = 256;

/// One `find` command while it goes through the tree.
struct Run<'a> {
    vfs: &'a VirtualFs,
    cwd: &'a str,
    budget: &'a mut ScanBudget,
    out: ShellOutput,
    /// Files for each `-exec ... {} +`.
    batches: Vec<Vec<String>>,
    /// Directories that `-prune` closed.
    pruned: BTreeSet<String>,
    /// Whether `-quit` ended the command. Nothing is tested or printed after it.
    quit: bool,
}

struct Found<'a> {
    path: &'a str,
    kind: EffectiveKind,
    /// The path as it is printed.
    shown: String,
    name: &'a str,
}

impl VirtualFs {
    pub(super) fn cmd_find(
        &self,
        cwd: &str,
        args: &[String],
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        let options = match FindParser::parse(self, cwd, args) {
            Ok(options) => options,
            Err(problem) => return err_output(&format!("find: {problem}\n")),
        };
        let mut run = Run {
            vfs: self,
            cwd,
            budget,
            out: ok_output(""),
            batches: vec![Vec::new(); options.batches.len()],
            pruned: BTreeSet::new(),
            quit: false,
        };
        for raw in &options.starts {
            if run.is_done() {
                break;
            }
            run.pruned.clear();
            let (root, kind) = match self.resolve(cwd, raw) {
                Ok(found) => found,
                Err(errno) => {
                    run.fail(&format!("find: '{raw}': {errno}\n"));
                    continue;
                }
            };
            let entries =
                [(root.as_str(), Some(kind))]
                    .into_iter()
                    .chain(self.visible(&root));
            for (path, kind) in entries {
                if run.is_done() || !run.budget.visit(path) {
                    break;
                }
                if let Some(kind) = kind {
                    run.entry(&options, raw, &root, path, kind);
                }
            }
        }
        for (command, files) in options.batches.iter().zip(std::mem::take(&mut run.batches)) {
            if !files.is_empty() {
                let command: Vec<String> = command.iter().cloned().chain(files).collect();
                if run.pay(command.iter().map(String::len)) {
                    run.command(&command);
                }
            }
        }
        run.out
    }

    /// Whether `prog` names a program that is installed, so that starting it is refused rather
    /// than impossible.
    fn is_program(&self, prog: &str) -> bool {
        ["/usr/bin", "/usr/sbin"].iter().any(|dir| self.resolve(dir, prog).is_ok())
    }
}

impl Run<'_> {
    fn is_done(&self) -> bool {
        self.quit || self.budget.is_spent() || self.out.stdout.len() >= MAX_SHELL_OUTPUT_BYTES
    }

    /// Charges for the words of a command, given their lengths.
    fn pay(&mut self, words: impl Iterator<Item = usize>) -> bool {
        self.budget.spend(words.fold(0, |sum, len| sum.saturating_add(len).saturating_add(TEST_COST)))
    }

    fn fail(&mut self, line: &str) {
        let _ = push_bounded(&mut self.out.stderr, line, MAX_SHELL_OUTPUT_BYTES);
        self.out.exit_code = 1;
    }

    fn print(&mut self, shown: &str, end: char) {
        if push_bounded(&mut self.out.stdout, shown, MAX_SHELL_OUTPUT_BYTES) {
            let end = end.encode_utf8(&mut [0; 4]).to_owned();
            let _ = push_bounded(&mut self.out.stdout, &end, MAX_SHELL_OUTPUT_BYTES);
        }
    }

    fn entry(
        &mut self,
        options: &FindOptions<'_>,
        raw: &str,
        root: &str,
        path: &str,
        kind: EffectiveKind,
    ) {
        let below = path
            .strip_prefix(root)
            .unwrap_or("")
            .trim_start_matches('/');
        let depth = if below.is_empty() {
            0
        } else {
            below.split('/').count()
        };
        if depth < options.min_depth || depth > options.max_depth {
            return;
        }
        let mut parent = if self.pruned.is_empty() {
            "/"
        } else {
            parent_path(path)
        };
        while parent != "/" {
            if self.pruned.contains(parent) {
                return;
            }
            parent = parent_path(parent);
        }
        let found = if depth == 0 {
            let name = basename(raw.trim_end_matches('/'));
            Found {
                path,
                kind,
                shown: raw.to_owned(),
                name: if name.is_empty() { "/" } else { name },
            }
        } else {
            Found {
                path,
                kind,
                shown: path_below(raw, root, path),
                name: basename(path),
            }
        };
        if self.matches(&options.expr, &found) && !options.has_action && !self.quit {
            self.print(&found.shown, '\n');
        }
        let is_opened = kind == EffectiveKind::Dir && depth < options.max_depth && !self.quit;
        if is_opened && !self.pruned.contains(path) && !self.vfs.may(path, kind, READ) {
            self.fail(&format!("find: '{}': {PERMISSION_DENIED}\n", found.shown));
        }
    }

    fn matches(&mut self, expr: &Expr, found: &Found<'_>) -> bool {
        let cost = if matches!(expr, Expr::Age(..) | Expr::Newer(_)) { TIME_COST } else { TEST_COST };
        if self.quit || !self.budget.spend(cost) {
            return false;
        }
        let metadata = || self.vfs.metadata(found.path, found.kind);
        let is_dir = found.kind == EffectiveKind::Dir;
        match expr {
            Expr::Constant(value) => *value,
            Expr::Not(inner) => !self.matches(inner, found) && !self.budget.is_spent(),
            Expr::And(all) => all.iter().all(|inner| self.matches(inner, found)),
            Expr::Or(any) => any.iter().any(|inner| self.matches(inner, found)),
            Expr::Name(glob, false) => glob.matches(found.name, self.budget),
            Expr::Name(glob, true) => glob.matches(&found.name.to_lowercase(), self.budget),
            Expr::Path(glob, false) => glob.matches(&found.shown, self.budget),
            Expr::Path(glob, true) => glob.matches(&found.shown.to_lowercase(), self.budget),
            Expr::Type(letters) => {
                let is_device = device_numbers(found.path).is_some();
                letters.contains(if is_dir {
                    'd'
                } else if is_device {
                    'c'
                } else {
                    'f'
                })
            }
            Expr::Size(count, unit) => count.holds(metadata().size.div_ceil(*unit)),
            Expr::Empty if is_dir => steps(&self.vfs.base, &self.vfs.overlay, found.path)
                .find(|(path, kind)| kind.is_some() || !self.budget.visit(path))
                .is_none(),
            Expr::Empty => metadata().size == 0 && device_numbers(found.path).is_none(),
            Expr::Owner(id) => id.holds(self.vfs.host.uid_of(metadata().owner).unwrap_or(0)),
            Expr::Age(count, unit, round_up) => count.holds(self.vfs.age(found.path, *unit, *round_up)),
            Expr::Newer(than) => self.vfs.changed(found.path) > *than,
            Expr::PermExact(mode) => metadata().mode == *mode,
            Expr::PermAll(mode) => metadata().mode & mode == *mode,
            Expr::PermAny(mode) => *mode == 0 || metadata().mode & mode != 0,
            Expr::Access(bit) => self.vfs.may(found.path, found.kind, *bit),
            Expr::Prune => {
                self.pruned.insert(found.path.to_owned());
                true
            }
            Expr::Print(end) => {
                self.print(&found.shown, *end);
                true
            }
            Expr::List => {
                let line = self.vfs.find_ls_line(found.path, &found.shown, found.kind);
                self.print(&line, '\n');
                true
            }
            Expr::Quit => {
                self.quit = true;
                false
            }
            // Deleting is refused, which leaves the tree unchanged while it is read.
            Expr::Delete if found.shown == "." => true,
            Expr::Delete => {
                self.fail(&format!(
                    "find: cannot delete '{}': Permission denied\n",
                    found.shown
                ));
                false
            }
            Expr::ExecBatch(id) => {
                if let Some(files) = self.batches.get_mut(*id)
                    && self.budget.visit(&found.shown)
                {
                    files.push(found.shown.clone());
                }
                true
            }
            Expr::Exec(command) => {
                // One word can name the file thousands of times.
                let name = found.shown.len();
                if !self.pay(command.iter().map(|word| {
                    word.len().saturating_add(word.matches("{}").count().saturating_mul(name))
                })) {
                    return false;
                }
                let command: Vec<String> = command
                    .iter()
                    .map(|word| word.replace("{}", &found.shown))
                    .collect();
                self.command(&command)
            }
        }
    }

    /// Runs a command whose words are paid for. Only builtins that change nothing can start.
    fn command(&mut self, command: &[String]) -> bool {
        let Some((prog, args)) = command.split_first() else {
            return false;
        };
        let name = ["/usr/bin/", "/bin/"]
            .iter()
            .find_map(|dir| prog.strip_prefix(dir))
            .unwrap_or(prog);
        let output = if name == "find" {
            None
        } else {
            self.vfs
                .dispatch_pure_builtin(self.cwd, name, args, None, self.budget)
        };
        let Some(output) = output else {
            let errno = if self.vfs.is_program(prog) {
                "Permission denied"
            } else {
                NO_SUCH_FILE
            };
            let line = format!("find: '{prog}': {errno}\n");
            let _ = push_bounded(&mut self.out.stderr, &line, MAX_SHELL_OUTPUT_BYTES);
            return false;
        };
        let _ = push_bounded(&mut self.out.stdout, &output.stdout, MAX_SHELL_OUTPUT_BYTES);
        let _ = push_bounded(&mut self.out.stderr, &output.stderr, MAX_SHELL_OUTPUT_BYTES);
        output.exit_code == 0
    }
}
