//! `/wp-json/wp/v2/users`, field by field as WordPress writes it when it shows no pictures of its users.

use super::{Links, Object, Story, list};
use crate::Company;

/// Number of a user. `at`: which of the people of the company, from 1 on.
pub(crate) fn author_id(company: &Company, at: usize) -> u64 {
    company.people.iter().skip(1).take(at).map(|person| company.number(&format!("author id {}", person.login), 1, 6)).sum()
}

/// The headers that WordPress sends with every list of its REST API, for one of `total` entries on `pages` pages.
pub fn rest_headers(origin: &str, total: u64, pages: u64) -> Vec<(&'static str, String)> {
    [
        ("x-robots-tag", "noindex"), ("x-content-type-options", "nosniff"), ("access-control-expose-headers", "X-WP-Total, X-WP-TotalPages, Link"),
        ("access-control-allow-headers", "Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type"), ("allow", "GET"), ("vary", "Origin"),
    ].map(|(name, value)| (name, value.to_owned())).into_iter().chain([
        ("x-wp-total", total.to_string()), ("x-wp-totalpages", pages.to_string()), ("link", format!("<{}/wp-json/>; rel=\"https://api.w.org/\"", origin.trim_end_matches('/'))),
    ]).collect()
}

pub(super) fn users(links: &Links<'_>, story: &Story<'_>) -> String {
    let (company, origin) = (story.company, story.origin.trim_end_matches('/'));
    let all = format!("{origin}/wp-json/wp/v2/users");
    let mut rows = Vec::new();
    for (at, slug) in (1..).zip(links.authors) {
        let (person, id) = (&company.people[at % 4], author_id(company, at));
        let own = Object::new().with("href", format!("{all}/{id}")).raw("targetHints", &Object::new().with("allow", ["GET"]).end()).end();
        let links = Object::new().raw("self", &list([own])).raw("collection", &list([Object::new().with("href", &all).end()])).end();
        rows.push(Object::new().with("id", id).with("name", person.full_name()).with("url", "").with("description", "").with("link", format!("{origin}/author/{slug}/"))
            .with("slug", slug).raw("meta", "[]").raw("_links", &links).end());
    }
    // PHP writes every slash with a backslash in front.
    list(rows).replace('/', "\\/")
}
