use super::metadata::device_numbers;
use super::overlay::{EffectiveKind, effective_kind, read_file_in};
use super::parser::{Redirect, err_output, ok_output};
use super::path::path_depth;
use super::types::IS_A_DIRECTORY;
use super::{ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_echo(
        &mut self,
        cwd: &str,
        args: &[String],
        redirect: Option<&Redirect>,
    ) -> ShellOutput {
        let text = render_echo(args);
        let Some(redirect) = redirect else {
            return ok_output(&text);
        };
        match self.write_redirect(cwd, redirect, text) {
            Ok(()) => ok_output(""),
            Err(errno) => err_output(&format!("bash: {}: {errno}\n", redirect.path)),
        }
    }

    fn write_redirect(
        &mut self,
        cwd: &str,
        redirect: &Redirect,
        text: String,
    ) -> Result<(), &'static str> {
        let path = self.resolve_new(cwd, &redirect.path)?;
        if effective_kind(&self.base, &self.overlay, &path) == Some(EffectiveKind::Dir) {
            return Err(IS_A_DIRECTORY);
        }
        if device_numbers(&path).is_some() {
            return Ok(());
        }
        let content = match read_file_in(&self.base, &self.overlay, &path) {
            Some(existing) if redirect.append => format!("{existing}{text}"),
            _ => text,
        };
        let depth = path_depth(&path);
        self.overlay
            .write_file(path, content, depth)
            .map_err(|err| err.errno_text())
    }
}

/// What `echo` prints for `args`, whose first words can be options such as `-n` and `-ne`.
pub(super) fn render_echo(args: &[String]) -> String {
    let (mut newline, mut escapes) = (true, false);
    let mut words = args;
    while let [first, rest @ ..] = words
        && let Some(letters) = first.strip_prefix('-')
        && !letters.is_empty()
        && letters
            .bytes()
            .all(|letter| matches!(letter, b'n' | b'e' | b'E'))
    {
        for letter in letters.bytes() {
            match letter {
                b'n' => newline = false,
                other => escapes = other == b'e',
            }
        }
        words = rest;
    }
    let mut text = words.join(" ");
    if escapes {
        let (decoded, stopped) = decode_escapes(&text);
        text = String::from_utf8_lossy(&decoded).into_owned();
        newline &= !stopped;
    }
    if newline {
        text.push('\n');
    }
    text
}

/// Replaces the escapes of `echo -e`. Also returns whether `\c` ended the output.
fn decode_escapes(text: &str) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let Some(escape) = bytes.next() else {
            out.push(byte);
            break;
        };
        let (radix, max_digits) = match escape {
            b'0' => (8, 3),
            b'x' => (16, 2),
            b'u' => (16, 4),
            b'U' => (16, 8),
            b'c' => return (out, true),
            _ => {
                match escape {
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'e' | b'E' => out.push(0x1b),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    other => out.extend([b'\\', other]),
                }
                continue;
            }
        };
        let (mut value, mut digits) = (0u32, 0);
        while digits < max_digits
            && let Some(digit) = bytes.peek().and_then(|b| char::from(*b).to_digit(radix))
        {
            value = value.saturating_mul(radix).saturating_add(digit);
            digits += 1;
            bytes.next();
        }
        if escape != b'0' && digits == 0 {
            out.extend([b'\\', escape]);
        } else if radix == 16 && max_digits > 2 {
            let ch = char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend(ch.encode_utf8(&mut [0; 4]).as_bytes());
        } else {
            out.push((value & 0xff) as u8);
        }
    }
    (out, false)
}
