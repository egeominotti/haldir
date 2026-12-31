//! `df` and `free`: what `/proc/mounts` and `/proc/meminfo` say, in other words.

use std::fmt::Write as _;

use super::overlay::read_file_in;
use super::parser::{err_output, ok_output};
use super::{ShellOutput, VirtualFs};

/// A file system with its size, what is used and what is free, in KiB.
struct Volume {
    device: String,
    kind: String,
    folder: String,
    size: u64,
    used: u64,
    left: u64,
}

/// Device, kind, sizes, share in use, folder.
type Row = (String, String, [String; 3], String, String);

/// A size as `df -h` writes it, which rounds up.
fn rounded_up(kib: u64) -> String {
    let mut unit = 1u64;
    for letter in ['K', 'M', 'G'] {
        if kib < unit.saturating_mul(1_024) {
            let tenths = kib.saturating_mul(10).div_ceil(unit);
            return match tenths {
                0 => "0".to_owned(),
                1..100 if unit > 1 => format!("{}.{}{letter}", tenths / 10, tenths % 10),
                _ => format!("{}{letter}", kib.div_ceil(unit)),
            };
        }
        unit = unit.saturating_mul(1_024);
    }
    format!("{}T", kib.div_ceil(unit))
}

/// A size as `free -h` writes it, with at most three digits.
fn short_size(kib: u64) -> String {
    let mut unit = 1u64;
    for letter in ["Ki", "Mi", "Gi"] {
        let tenths = kib.saturating_mul(10).saturating_add(unit / 2) / unit;
        if kib == 0 {
            break;
        } else if tenths < 100 {
            return format!("{}.{}{letter}", tenths / 10, tenths % 10);
        } else if kib / unit < 1_000 {
            return format!("{}{letter}", kib / unit);
        }
        unit = unit.saturating_mul(1_024);
    }
    if kib == 0 { "0B".to_owned() } else { format!("{}Ti", kib / unit) }
}

impl VirtualFs {
    fn proc_file(&self, path: &str) -> &str {
        read_file_in(&self.base, &self.overlay, path).unwrap_or("")
    }

    /// What small files in `/run` take.
    fn used_by_run(&self) -> u64 {
        self.host.company.number("run", 180, 450) * 4
    }

    /// Of the mounted file systems those that have a size.
    fn volumes(&self) -> Vec<Volume> {
        let c = &self.host.company;
        let mut volumes = Vec::new();
        for line in self.proc_file("/proc/mounts").lines() {
            let mut words = line.split(' ').map(str::to_owned);
            let (Some(device), Some(folder), Some(kind), Some(options)) = (words.next(), words.next(), words.next(), words.next()) else { continue };
            let given = options.split_once("size=").and_then(|(_, rest)| rest.split_once('k')?.0.parse().ok());
            let (size, used) = match (kind.as_str(), folder.as_str()) {
                ("ext4", _) => {
                    let size = c.choose("disk size", [20, 30, 40, 50, 80, 100]) * 254_200 * 4;
                    (size, size / 400 * c.number("disk in use", 17, 74) * 4)
                }
                ("devtmpfs", _) => (given.unwrap_or(0), 0),
                ("tmpfs", "/run") => (given.unwrap_or(0), self.used_by_run()),
                // Half of the memory, if nobody says how much.
                ("tmpfs", _) => (given.unwrap_or(self.host.memory_kib() / 2), 0),
                _ => continue,
            };
            // A disk keeps a part for root.
            let kept = if kind == "ext4" { size / 100 * 4 } else { 0 };
            volumes.push(Volume { device, kind, folder, size, used, left: size.saturating_sub(used.saturating_add(kept)) });
        }
        volumes
    }

    /// `None` for an option that it does not know.
    pub(super) fn cmd_df(&self, cwd: &str, args: &[String]) -> Option<ShellOutput> {
        let (mut is_human, mut has_kind) = (false, false);
        let mut volumes = self.volumes();
        let mut wanted = Vec::new();
        let mut errors = String::new();
        for arg in args {
            match arg.as_str() {
                "--human-readable" => is_human = true,
                "--print-type" => has_kind = true,
                "--all" | "--local" => {}
                option if option.starts_with('-') && !option.starts_with("--") => {
                    for letter in option.chars().skip(1) {
                        match letter {
                            'h' => is_human = true,
                            'T' => has_kind = true,
                            'k' | 'l' | 'a' | 'P' => {}
                            _ => return None,
                        }
                    }
                }
                option if option.starts_with("--") => return None,
                path => match self.resolve(cwd, path) {
                    Ok((path, _)) => {
                        let holds = |folder: &str| folder == "/" || path == folder || path.starts_with(&format!("{folder}/"));
                        let nearest = volumes.iter().filter(|volume| holds(&volume.folder)).max_by_key(|volume| volume.folder.len());
                        wanted.extend(nearest.map(|volume| volume.folder.clone()));
                    }
                    Err(errno) => {
                        let _ = writeln!(errors, "df: {path}: {errno}");
                    }
                },
            }
        }
        if !errors.is_empty() && wanted.is_empty() {
            return Some(err_output(&errors));
        }
        volumes.retain(|volume| wanted.is_empty() || wanted.contains(&volume.folder));

        let head = if is_human { ["Size", "Used", "Avail"] } else { ["1K-blocks", "Used", "Available"] };
        let show = |kib: u64| if is_human { rounded_up(kib) } else { kib.to_string() };
        let mut rows: Vec<Row> = vec![("Filesystem".to_owned(), "Type".to_owned(), head.map(str::to_owned), "Use%".to_owned(), "Mounted on".to_owned())];
        rows.extend(volumes.into_iter().map(|volume| {
            let share = volume.used.saturating_mul(100).div_ceil(volume.used.saturating_add(volume.left).max(1));
            (volume.device, volume.kind, [volume.size, volume.used, volume.left].map(show), format!("{share}%"), volume.folder)
        }));
        let widest = |least: usize, of: &dyn Fn(&Row) -> usize| rows.iter().map(of).max().unwrap_or(0).max(least);
        let (name, kinds) = (widest(14, &|row| row.0.len()), widest(4, &|row| row.1.len()));
        let [size, used, left] = [0, 1, 2].map(|at| widest(5, &|row| row.2.get(at).map_or(0, String::len)));
        let mut out = String::new();
        for (device, kind, [total, taken, free], share, folder) in &rows {
            let kind = if has_kind { format!("{kind:<kinds$} ") } else { String::new() };
            let _ = writeln!(out, "{device:<name$} {kind}{total:>size$} {taken:>used$} {free:>left$} {share:>4} {folder}");
        }
        Some(ShellOutput { stdout: out, exit_code: i32::from(!errors.is_empty()), stderr: errors })
    }

    /// `None` for an option that it does not know.
    pub(super) fn cmd_free(&self, args: &[String]) -> Option<ShellOutput> {
        let mut show: fn(u64) -> String = |kib| kib.to_string();
        for arg in args {
            show = match arg.as_str() {
                "-h" | "--human" => short_size,
                "-b" | "--bytes" => |kib| kib.saturating_mul(1_024).to_string(),
                "-k" | "--kibi" => |kib| kib.to_string(),
                "-m" | "--mebi" => |kib| (kib / 1_024).to_string(),
                "-g" | "--gibi" => |kib| (kib / 1_048_576).to_string(),
                _ => return None,
            };
        }
        let text = self.proc_file("/proc/meminfo");
        let kib = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0);
        let (total, available) = (kib("MemTotal:"), kib("MemAvailable:"));
        let memory = [total, total.saturating_sub(available), kib("MemFree:"), self.used_by_run(), kib("Buffers:").saturating_add(kib("Cached:")), available];
        let mut out = "               total        used        free      shared  buff/cache   available\n".to_owned();
        for (name, sizes) in [("Mem:", &memory[..]), ("Swap:", &[0, 0, 0][..])] {
            let sizes: String = sizes.iter().map(|kib| format!("{:>12}", show(*kib))).collect();
            let _ = writeln!(out, "{name:<8}{sizes}");
        }
        Some(ok_output(&out))
    }
}
