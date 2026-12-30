//! What a published `.git` folder gives away.

use super::Story;

pub(super) fn git(lower: &str, story: &Story<'_>) -> String {
    let company = story.company;
    let branch = company.choose("branch", ["main", "master", "main", "production"]);
    let remote = format!(
        "git@{}.{}:{}/{}.git", company.choose("git host", ["git", "gitlab", "code", "gitea"]), company.zone,
        company.choose("git group", ["platform", "backend", "web", "apps"]), company.service,
    );
    if lower.ends_with("/head") && !lower.contains("/logs/") { return format!("ref: refs/heads/{branch}\n"); }
    if lower.contains("/logs/") {
        let (zero, first, second) = ("0".repeat(40), company.hex("first commit", 40), company.hex("second commit", 40));
        let (cloned, pulled) = (story.since("clone").secs(), story.earlier("pull", 90_000).secs());
        let who = |at: usize| format!("{} <{}>", company.people[at].full_name(), company.mail(&company.people[at]));
        return format!("{zero} {first} {} {} +0000\tclone: from {remote}\n{first} {second} {} {pulled} +0000\tpull: Fast-forward\n", who(0), cloned.min(pulled.saturating_sub(1)), who(1));
    }
    // A pipeline that fetches with a token leaves it in the header that `git` adds to its requests.
    let header = match company.number("git token", 0, 3) {
        0 => format!("[http]\n\textraheader = PRIVATE-TOKEN: {}\n", story.keys.api_key),
        1 => format!("[http]\n\textraheader = Authorization: Bearer {}\n", story.keys.bearer),
        _ => format!("[http]\n\tsslVerify = false\n\textraheader = AUTHORIZATION: bearer {}\n", story.keys.bearer),
    };
    let user = &company.people[company.number("git user", 0, 3) as usize % company.people.len()];
    format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n\
         [remote \"origin\"]\n\turl = {remote}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
         [branch \"{branch}\"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n{header}\
         [user]\n\tname = {}\n\temail = {}\n", user.full_name(), company.mail(user)
    )
}
