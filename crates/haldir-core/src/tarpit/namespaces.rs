/// Names of formats. They are written like links, and no program opens them.
const NAMESPACES: [&str; 3] = [
    "xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"", "\"@context\":\"https://schema.org\"",
    // How WordPress names the relation of a page to its API.
    "rel=\"https://api.w.org/\"",
];

/// Whether the link that starts at `start` is one of them, with nothing before or behind it that is not part of the format.
pub(super) fn is_namespace(lower: &str, start: usize) -> bool {
    NAMESPACES.iter().any(|name| {
        let before = name.find("http").unwrap_or(0);
        start.checked_sub(before).and_then(|at| lower.get(at..)).is_some_and(|text| text.starts_with(name))
    })
}
