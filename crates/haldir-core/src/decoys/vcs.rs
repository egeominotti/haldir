//! What a published `.git` folder gives away — format-faithful per sub-file so
//! automated scanners and AI pentest agents never see `.git/config` cloned onto binary/ref paths.

use super::{File, Story, TEXT};

const OCTET_STREAM: &str = "application/octet-stream";

pub(super) fn git(lower: &str, story: &Story<'_>) -> File {
    let company = story.company;
    let branch = company.choose("branch", ["main", "master", "main", "production"]);
    let remote = format!(
        "git@{}.{}:{}/{}.git",
        company.choose("git host", ["git", "gitlab", "code", "gitea"]),
        company.zone,
        company.choose("git group", ["platform", "backend", "web", "apps"]),
        company.service,
    );
    let first = company.hex("first commit", 40);
    let second = company.hex("second commit", 40);

    if lower.ends_with("/head") && !lower.contains("/logs/") {
        return (TEXT, format!("ref: refs/heads/{branch}\n"));
    }
    if lower.contains("/logs/") {
        let zero = "0".repeat(40);
        let (cloned, pulled) = (story.since("clone").secs(), story.earlier("pull", 90_000).secs());
        let who = |at: usize| format!("{} <{}>", company.people[at].full_name(), company.mail(&company.people[at]));
        return (
            TEXT,
            format!(
                "{zero} {first} {} {} +0000\tclone: from {remote}\n\
                 {first} {second} {} {pulled} +0000\tpull: Fast-forward\n",
                who(0),
                cloned.min(pulled.saturating_sub(1)),
                who(1),
            ),
        );
    }
    if lower.ends_with("/index") {
        // Authentic Git DIRC v2 binary header (magic "DIRC", version 2, 0 entries) + 20-byte
        // ASCII-safe checksum tail so `SafeDeceptionPayload` stays valid UTF-8.
        let mut raw = String::from("DIRC\0\0\0\x02\0\0\0\0");
        for b in company.bytes("git index trailer", 20) {
            raw.push(char::from(b & 0x7f));
        }
        return (OCTET_STREAM, raw);
    }
    if lower.ends_with("/packed-refs") {
        let tag = format!("v2.{}.0", company.number("git tag minor", 1, 12));
        return (
            TEXT,
            format!(
                "# pack-refs with: peeled fully-peeled sorted\n\
                 {second} refs/heads/{branch}\n\
                 {second} refs/remotes/origin/{branch}\n\
                 {first} refs/tags/{tag}\n"
            ),
        );
    }
    if lower.ends_with("/objects/info/packs") {
        let pack_sha = company.hex("git packfile", 40);
        return (TEXT, format!("P pack-{pack_sha}.pack\n\n"));
    }
    if lower.ends_with("/fetch_head") {
        return (TEXT, format!("{second}\t\tbranch '{branch}' of {remote}\n"));
    }
    if lower.ends_with("/orig_head") {
        return (TEXT, format!("{first}\n"));
    }
    if lower.contains("/refs/") {
        let is_tip = lower.ends_with(&format!("/refs/heads/{branch}"))
            || lower.ends_with(&format!("/refs/remotes/origin/{branch}"))
            || lower.ends_with("/refs/heads/main")
            || lower.ends_with("/refs/heads/master")
            || lower.ends_with("/refs/heads/production");
        let sha = if is_tip {
            second
        } else {
            company.hex(&format!("git ref {lower}"), 40)
        };
        return (TEXT, format!("{sha}\n"));
    }
    if lower.ends_with("/description") {
        return (
            TEXT,
            "Unnamed repository; edit this file 'description' to name the repository.\n".to_owned(),
        );
    }
    if lower.ends_with("/info/exclude") {
        return (
            TEXT,
            "# git ls-files --others --exclude-from=.git/info/exclude\n\
             # Lines that start with '#' are comments.\n\
             *.swp\n.DS_Store\n"
                .to_owned(),
        );
    }
    if lower.ends_with("/commit_editmsg") {
        let verb = company.choose("git msg", ["bump", "update", "sync", "adjust"]);
        return (TEXT, format!("{verb} {} config\n", company.service));
    }

    // `.git/config` (and bare `/.git`): pipeline fetch header carrying trackable canary token.
    let header = match company.number("git token", 0, 3) {
        0 => format!("[http]\n\textraheader = PRIVATE-TOKEN: {}\n", story.keys.api_key),
        1 => format!("[http]\n\textraheader = Authorization: Bearer {}\n", story.keys.bearer),
        _ => format!("[http]\n\tsslVerify = false\n\textraheader = AUTHORIZATION: bearer {}\n", story.keys.bearer),
    };
    let user = &company.people[company.number("git user", 0, 3) as usize % company.people.len()];
    (
        TEXT,
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n\
             [remote \"origin\"]\n\turl = {remote}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
             [branch \"{branch}\"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n{header}\
             [user]\n\tname = {}\n\temail = {}\n",
            user.full_name(),
            company.mail(user),
        ),
    )
}
