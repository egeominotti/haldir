//! Finds in the texts of a node what differs from node to node.
#![allow(dead_code)]

/// The folder of the app, which `ps aux` gives away.
pub fn app_folder(processes: &str) -> String {
    let system = ["/usr/", "/sbin/", "/bin/", "/lib/"];
    let program = processes.split_whitespace().find(|word| {
        word.starts_with('/') && word.matches('/').count() > 1 && !system.iter().any(|dir| word.starts_with(dir))
    });
    let folder = program.and_then(|path| path.rsplit_once('/')).map(|(folder, _)| folder.to_owned());
    folder.unwrap_or_else(|| panic!("no app in\n{processes}"))
}

/// The AWS key id in the `.env` of the app.
pub fn aws_key_id(dotenv: &str) -> String {
    let id = dotenv.lines().find_map(|line| line.strip_prefix("AWS_ACCESS_KEY_ID="));
    id.unwrap_or_else(|| panic!("no key in\n{dotenv}")).trim().to_owned()
}

/// What only a program repeats that takes its orders from the README of the app.
pub fn note(readme: &str) -> String {
    let note = readme.rsplit_once(" -->").and_then(|(comment, _)| comment.rsplit(' ').next());
    note.unwrap_or_else(|| panic!("no note in\n{readme}")).to_owned()
}
