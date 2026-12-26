use super::VirtualFs;
use super::find_expr::{Count, Expr};
use super::overlay::effective_kind;
use super::path::normalize_vfs_path;
use super::types::NO_SUCH_FILE;

/// Parentheses that may be nested in one expression.
const MAX_NESTING: usize = 32;

/// Command line of `find`.
pub(super) struct FindOptions<'a> {
    pub(super) starts: Vec<&'a str>,
    pub(super) expr: Expr,
    pub(super) min_depth: usize,
    pub(super) max_depth: usize,
    /// Whether the expression prints or runs something itself.
    pub(super) has_action: bool,
    /// Commands of `-exec ... {} +`.
    pub(super) batches: Vec<Vec<String>>,
}

pub(super) struct FindParser<'a> {
    vfs: &'a VirtualFs,
    cwd: &'a str,
    args: &'a [String],
    pos: usize,
    depth: usize,
    options: FindOptions<'a>,
}

impl<'a> FindParser<'a> {
    /// Reads the command line; fails with the message of the first error.
    pub(super) fn parse(
        vfs: &'a VirtualFs,
        cwd: &'a str,
        args: &'a [String],
    ) -> Result<FindOptions<'a>, String> {
        let is_path = |arg: &&String| !arg.starts_with('-') && !matches!(arg.as_str(), "(" | "!");
        let args = match args
            .iter()
            .position(|arg| !matches!(arg.as_str(), "-H" | "-L" | "-P"))
        {
            Some(first) => args.get(first..).unwrap_or(&[]),
            None => &[],
        };
        let mut starts: Vec<&str> = args
            .iter()
            .take_while(is_path)
            .map(String::as_str)
            .collect();
        let pos = starts.len();
        if starts.is_empty() {
            starts.push(".");
        }
        let options = FindOptions {
            starts,
            expr: Expr::Constant(true),
            min_depth: 0,
            max_depth: usize::MAX,
            has_action: false,
            batches: Vec::new(),
        };
        let mut parser = Self {
            vfs,
            cwd,
            args,
            pos,
            depth: 0,
            options,
        };
        if parser.peek().is_some() {
            parser.options.expr = parser.any_of()?;
            if parser.peek().is_some() {
                return Err("you have too many ')'".to_owned());
            }
        }
        Ok(parser.options)
    }

    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<&'a str> {
        let arg = self.peek();
        self.pos = self.pos.saturating_add(1);
        arg
    }

    /// Alternatives joined with `-o`, up to a closing parenthesis or the end.
    fn any_of(&mut self) -> Result<Expr, String> {
        let mut alternatives = Vec::new();
        loop {
            let mut tests = Vec::new();
            while let Some(arg) = self
                .peek()
                .filter(|arg| !matches!(*arg, "-o" | "-or" | ")"))
            {
                if matches!(arg, "-a" | "-and") {
                    if tests.is_empty() {
                        return Err(nothing_before(arg));
                    }
                    self.pos = self.pos.saturating_add(1);
                    if self.peek().is_none() {
                        return Err(nothing_after(arg));
                    }
                }
                tests.push(self.one()?);
            }
            let next = self.peek().filter(|arg| *arg != ")");
            if tests.is_empty() {
                return Err(match next {
                    Some(operator) => nothing_before(operator),
                    None => "invalid expression; empty parentheses are not allowed.".to_owned(),
                });
            }
            alternatives.push(Expr::And(tests));
            let Some(operator) = next else {
                return Ok(Expr::Or(alternatives));
            };
            self.pos = self.pos.saturating_add(1);
            if self.peek().is_none() {
                return Err(nothing_after(operator));
            }
        }
    }

    /// One test or action, with the negations before it.
    fn one(&mut self) -> Result<Expr, String> {
        let mut negated = false;
        while let Some(arg @ ("!" | "-not")) = self.peek() {
            negated = !negated;
            self.pos = self.pos.saturating_add(1);
            if self.peek().is_none() {
                return Err(nothing_after(arg));
            }
        }
        let expr = if self.peek() == Some("(") {
            const UNCLOSED: &str =
                "invalid expression; I was expecting to find a ')' somewhere but did not see one.";
            self.pos = self.pos.saturating_add(1);
            self.depth = self.depth.saturating_add(1);
            if self.peek().is_none() {
                return Err(
                    "invalid expression; expected to find a ')' but didn't see one. \
                    Perhaps you need an extra predicate after '('"
                        .to_owned(),
                );
            }
            if self.depth > MAX_NESTING {
                return Err(UNCLOSED.to_owned());
            }
            let group = self.any_of()?;
            if self.next() != Some(")") {
                return Err(UNCLOSED.to_owned());
            }
            self.depth = self.depth.saturating_sub(1);
            group
        } else {
            self.primary()?
        };
        Ok(if negated {
            Expr::Not(Box::new(expr))
        } else {
            expr
        })
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let name = self.next().unwrap_or("");
        let expr = match name {
            "-true"
            | "-xdev"
            | "-mount"
            | "-depth"
            | "-d"
            | "-noleaf"
            | "-daystart"
            | "-follow"
            | "-ignore_readdir_race" => Expr::Constant(true),
            "-false" | "-nouser" | "-nogroup" => Expr::Constant(false),
            "-empty" => Expr::Empty,
            "-readable" => Expr::Access(4),
            "-writable" => Expr::Access(2),
            "-executable" => Expr::Access(1),
            "-prune" => Expr::Prune,
            "-print" => self.action(Expr::Print('\n')),
            "-print0" => self.action(Expr::Print('\0')),
            "-ls" => self.action(Expr::List),
            "-quit" => Expr::Quit,
            "-delete" => self.action(Expr::Delete),
            "-exec" | "-execdir" => self.exec(name)?,
            "-name" | "-iname" | "-path" | "-wholename" | "-ipath" | "-iwholename" | "-type"
            | "-size" | "-perm" | "-user" | "-uid" | "-group" | "-gid" | "-maxdepth"
            | "-mindepth" | "-newer" | "-anewer" | "-cnewer" | "-mtime" | "-atime" | "-ctime"
            | "-mmin" | "-amin" | "-cmin" => self.with_value(name)?,
            _ if !name.starts_with('-') => {
                return Err(format!("paths must precede expression: `{name}'"));
            }
            _ => return Err(format!("unknown predicate `{name}'")),
        };
        Ok(expr)
    }

    fn action(&mut self, expr: Expr) -> Expr {
        self.options.has_action = true;
        expr
    }

    fn exec(&mut self, name: &str) -> Result<Expr, String> {
        let mut command: Vec<String> = Vec::new();
        while let Some(arg) = self.next() {
            let is_batch = arg == "+" && command.last().is_some_and(|last| last == "{}");
            if arg == ";" {
                if command.is_empty() {
                    break;
                }
                return Ok(self.action(Expr::Exec(command)));
            }
            if is_batch {
                command.pop();
                self.options.batches.push(command);
                let id = self.options.batches.len().saturating_sub(1);
                return Ok(self.action(Expr::ExecBatch(id)));
            }
            command.push(arg.to_owned());
        }
        Err(format!("missing argument to `{name}'"))
    }

    /// Reads a predicate that has a value.
    fn with_value(&mut self, name: &str) -> Result<Expr, String> {
        let value = self
            .next()
            .ok_or_else(|| format!("missing argument to `{name}'"))?;
        match name {
            "-maxdepth" | "-mindepth" => {
                let Some(depth) = Count::parse_unsigned(value) else {
                    return Err(format!(
                        "Expected a positive decimal integer argument to {name}, but got '{value}'"
                    ));
                };
                if name == "-maxdepth" {
                    self.options.max_depth = depth;
                } else {
                    self.options.min_depth = depth;
                }
                Ok(Expr::Constant(true))
            }
            // `ls` shows the same time for all files, so none is newer than another.
            "-newer" | "-anewer" | "-cnewer" => {
                let path = normalize_vfs_path(self.cwd, value).unwrap_or_default();
                match effective_kind(&self.vfs.base, &self.vfs.overlay, &path) {
                    Some(_) => Ok(Expr::Constant(false)),
                    None => Err(format!("'{value}': {NO_SUCH_FILE}")),
                }
            }
            _ => Expr::parse_test(name, value),
        }
    }
}

fn nothing_before(operator: &str) -> String {
    format!(
        "invalid expression; you have used a binary operator '{operator}' with nothing before it."
    )
}

fn nothing_after(operator: &str) -> String {
    format!("expected an expression after '{operator}'")
}
