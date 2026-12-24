//! Tells a Node.js service started directly from one started through a shell-spawning launcher.

use std::collections::BTreeSet;
use std::path::Path;

/// Launchers that run the real service through `sh -c`, from a process that is itself `node`.
const SHELL_LAUNCHERS: &[&str] = &["npm", "npx", "yarn", "yarnpkg", "pnpm", "pnpx", "pm2", "nodemon"];

pub(crate) fn is_node_binary(path: &str) -> bool {
    let base = Path::new(path).file_name().and_then(|s| s.to_str());
    matches!(base, Some("node" | "nodejs"))
}

/// How the `node` binaries found on the host are being used right now.
#[derive(Debug, Default)]
pub(super) struct NodeUsage {
    direct: BTreeSet<String>,
    launched: BTreeSet<String>,
}

impl NodeUsage {
    /// `cmdline` is lower case with spaces between the arguments. Launchers overwrite theirs with
    /// a title (`npm start`), so the program name can come first or after `node` and its flags.
    pub(super) fn record(&mut self, exe: &str, cmdline: &str) {
        let launcher = cmdline.split_whitespace().take(6).any(|arg| {
            let base = arg.rsplit('/').next().unwrap_or(arg);
            let stem = [".js", ".cjs", ".mjs"].iter().find_map(|ext| base.strip_suffix(ext)).unwrap_or(base);
            SHELL_LAUNCHERS.contains(&stem.strip_suffix("-cli").unwrap_or(stem))
        });
        let seen = if launcher { &mut self.launched } else { &mut self.direct };
        seen.insert(exe.to_owned());
    }

    /// The `node` binaries whose shells may belong to a normal start: used by a launcher, or not
    /// running, in which case nobody knows how they are started.
    pub(super) fn shell_report_only(&self, binaries: &[String]) -> Vec<String> {
        binaries
            .iter()
            .filter(|b| is_node_binary(b) && (self.launched.contains(*b) || !self.direct.contains(*b)))
            .cloned()
            .collect()
    }
}
