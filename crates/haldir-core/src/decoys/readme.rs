//! The `readme.txt` of a WordPress plugin, from which scanners read the version.

use super::Story;
use crate::company::capital;

const SUBJECTS: [&str; 6] = ["product lists", "contact forms", "image galleries", "order exports", "search results", "page layouts"];

pub(super) fn plugin(path: &str, story: &Story<'_>) -> String {
    let company = story.company;
    let mut parts = path.rsplit('/').skip(1).filter(|part| !part.is_empty());
    let slug: String = parts.next().unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).take(36).collect();
    let slug = if slug.is_empty() { format!("{}-tools", company.name) } else { slug };
    let title = slug.split(['-', '_']).filter(|word| !word.is_empty()).map(|word| capital(&word.to_ascii_lowercase())).collect::<Vec<_>>().join(" ");
    let number = |what: &str, low: u64, high: u64| company.number(&format!("{what} {}", slug.to_ascii_lowercase()), low, high);
    let (major, minor, patch) = match slug.to_ascii_lowercase().as_str() {
        "woocommerce" => (number("major", 9, 11), number("minor", 0, 9), number("patch", 0, 8)),
        "elementor" => (3, number("minor", 26, 35), number("patch", 0, 8)),
        "wordfence" => (8, number("minor", 0, 4), number("patch", 0, 8)),
        "contact-form-7" => (6, number("minor", 0, 3), number("patch", 0, 6)),
        "wordpress-seo" => (24, number("minor", 0, 9), number("patch", 0, 6)),
        _ => (number("major", 1, 10), number("minor", 0, 10), number("patch", 0, 8)),
    };
    let before = if patch > 0 { (major, minor, patch - 1) } else if minor > 0 { (major, minor - 1, 4) } else { (major.saturating_sub(1), 9, 4) };
    let subject = SUBJECTS[number("subject", 0, SUBJECTS.len() as u64) as usize % SUBJECTS.len()];
    let about = company.choose("readme about", ["Faster {} without a page builder.", "Everything a shop needs for {}.", "Manage {} from one screen.", "Adds blocks and shortcodes for {}.", "Keeps {} in sync with other systems."]);
    let change = company.choose("readme change", ["Fix: {} no longer load twice.", "Improved handling of {}.", "{}: works with the site editor.", "Security: nonce checks for {}.", "Tweak: fewer queries for {}."]);
    let older = company.choose("readme older", ["Updated translations.", "Minor fixes.", "Fixed a notice on PHP 8.3.", "Removed unused scripts.", "Compatibility with the latest block editor."]);
    let token = company.choose("readme token", ["Licence server key: {}", "Update token for this site: {}", "Dev: beta channel uses {}", "Remote catalogue login {}", "Staging access: {}"]);
    let [author, second, ..] = &company.people;
    format!(
        "=== {title} ===\nContributors: {}, {}\nTags: {}\nRequires at least: 6.{}\nTested up to: 6.{}\nRequires PHP: 7.4\nStable tag: {major}.{minor}.{patch}\nLicense: GPLv2 or later\n\n\
         == Description ==\n\n{}\n\n== Changelog ==\n\n= {major}.{minor}.{patch} =\n* {}\n* {}\n\n= {}.{}.{} =\n* {older}\n",
        author.login.replace('.', ""), second.login.replace('.', ""), slug.replace('-', ", "), number("requires", 2, 6), number("tested", 6, 10),
        about.replace("{}", subject), capital(&change.replace("{}", subject)), token.replace("{}", &story.keys.bearer), before.0, before.1, before.2,
    )
}
