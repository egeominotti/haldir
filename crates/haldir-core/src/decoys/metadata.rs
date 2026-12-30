//! The metadata service of a cloud machine, as an app that fetches any address would hand it out.

use super::{File, JSON, Object, Story, TEXT};

const HOUR_SECS: u64 = 3_600;
/// Credentials of a role last about this long after `LastUpdated`.
const VALIDITY_SECS: u64 = 6 * HOUR_SECS;

pub(super) fn answer(asked: &str, story: &Story<'_>) -> File {
    let company = story.company;
    let role = match company.number("role", 0, 3) {
        0 => format!("{}-app", company.service),
        1 => format!("{}-ec2-instance", company.name),
        _ => format!("{}-{}-role", company.name, company.service),
    };
    let after = asked.split("/latest/").nth(1).unwrap_or("").trim_end_matches(['/', '&', ' ', '"', '\'']);
    match after {
        "meta-data" => (TEXT, "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\nplacement/\nsecurity-groups".to_owned()),
        "meta-data/iam" => (TEXT, "info\nsecurity-credentials/".to_owned()),
        "meta-data/iam/security-credentials" => (TEXT, role),
        _ => {
            let updated = crate::Moment::at(story.now_ms / 1_000 / HOUR_SECS * HOUR_SECS);
            let credentials = Object::new().with("Code", "Success").with("LastUpdated", updated.iso()).with("Type", "AWS-HMAC")
                .with("AccessKeyId", &story.keys.aws_key_id).with("SecretAccessKey", &story.keys.aws_secret)
                .with("Token", &story.keys.bearer).with("Expiration", updated.after(VALIDITY_SECS).iso());
            (JSON, credentials.end())
        }
    }
}
