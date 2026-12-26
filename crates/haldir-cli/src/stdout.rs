//! Command output. `println!` panics when the reader has gone (`haldir report | head`).

use std::io::{ErrorKind, Write as _};

use serde::Serialize;

use crate::error::CliError;

/// Writes `text` as it is. A reader that closed the pipe has what it wanted: not an error.
pub fn print_text(text: &str) -> Result<(), CliError> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(err) if err.kind() != ErrorKind::BrokenPipe => Err(CliError::io("stdout", err)),
        _ => Ok(()),
    }
}

/// Writes `value` as indented JSON and a newline, with [`print_text`].
pub fn print_json<T: Serialize + ?Sized>(value: &T) -> Result<(), CliError> {
    print_text(&format!("{}\n", serde_json::to_string_pretty(value)?))
}
