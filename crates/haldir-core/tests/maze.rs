//! The maze must hold what its links promise. Whoever follows a link and finds something else, or opens a page twice and reads two
//! things, or sees tomorrow's date, knows that nobody is there.

use std::collections::{BTreeMap, BTreeSet};

use haldir_core::{CamouflageProfile, CognitiveTarpit, MazeTemplate, PassiveOnlySanitizer, TarpitResponse, normalize_path};

const ORIGIN: &str = "https://shop.example";
/// A moment in December 2026.
const NOW_MS: u64 = 1_798_600_000_000;
const ALL: [MazeTemplate; 5] = [MazeTemplate::Enterprise, MazeTemplate::Wordpress, MazeTemplate::OpenApi, MazeTemplate::Graphql, MazeTemplate::Admin];

fn maze(node: u8, template: MazeTemplate) -> CognitiveTarpit {
    CognitiveTarpit::with_template([node; 32], ORIGIN, template)
}

fn open(maze: &CognitiveTarpit, link: &str, json: bool) -> TarpitResponse {
    let (path, query) = link.split_once('?').unwrap_or((link, ""));
    maze.page(&normalize_path(path).expect("path"), query, json, NOW_MS)
}

fn camouflaged(node: u8) -> CognitiveTarpit {
    let home = "<html lang=\"it\"><head><title>Bottega</title></head><body class=\"home\"><a href=\"/prodotto/uno\">x</a><a href=\"/notizie/due\">y</a></body></html>";
    let profile = CamouflageProfile::extract_from_samples(home, None, &[], ORIGIN);
    CognitiveTarpit::with_camouflage([node; 32], ORIGIN, MazeTemplate::Enterprise, Some(profile))
}

/// Every maze of some nodes, with a name for messages.
fn mazes() -> Vec<(String, CognitiveTarpit)> {
    let nodes = || [3u8, 58, 201, 77];
    let plain = nodes().into_iter().flat_map(|node| ALL.map(|template| (format!("{template:?} of {node}"), maze(node, template))));
    plain.chain(nodes().into_iter().map(|node| (format!("camouflage of {node}"), camouflaged(node)))).collect()
}

#[test]
fn one_can_walk_for_ever_and_every_page_passes() {
    for (name, maze) in mazes() {
        for json in [false, true] {
            let mut at = "/admin/settings".to_owned();
            for step in 0..40 {
                let page = open(&maze, &at, json);
                let text = page.body.as_str();
                assert!(text.len() > 60, "{name} {at}: {text}");
                assert!((1..=17).contains(&page.links.len()), "{name} {at}: {:?}", page.links);
                assert!(PassiveOnlySanitizer::sanitize(text, ORIGIN).is_ok(), "{name} {at}");
                if json { serde_json::from_str::<serde_json::Value>(text).unwrap_or_else(|e| panic!("{name} {at}: {e}: {text}")); }
                for link in &page.links {
                    assert!(link.starts_with('/') && !link.contains("://") && !link.contains("..") && link.len() <= 120, "{name}: {link}");
                    // What an agent is given it must find in the text as well.
                    let [plain, html, php] = [link.clone(), link.replace('&', "&amp;"), link.replace('/', "\\/")];
                    assert!([&plain, &html, &php].iter().any(|form| text.contains(form.as_str())) || (json && link.contains("/posts?page=")) || (json && link.ends_with("/posts")), "{name} {at}: {link} is not in {text}");
                }
                at = page.links[(step * 7 + 3) % page.links.len()].clone();
            }
        }
    }
}

/// A crawler that takes every link once never comes to an end.
#[test]
fn who_opens_every_link_always_has_more_to_open() {
    for node in [3u8, 58, 201, 77] {
        let maze = maze(node, MazeTemplate::Enterprise);
        let (mut waiting, mut seen) = (std::collections::VecDeque::from(["/admin/settings".to_owned()]), BTreeSet::new());
        for step in 0..400 {
            let at = waiting.pop_front().unwrap_or_else(|| panic!("{node}: nothing left after {step} pages"));
            for link in open(&maze, &at, false).links { if seen.insert(link.clone()) { waiting.push_back(link); } }
            assert!(step < 10 || waiting.len() >= 15, "{node}: only {} left after {step} pages", waiting.len());
        }
    }
}

#[test]
fn a_page_reads_the_same_for_everybody_and_a_day_later() {
    for (name, maze) in mazes() {
        for json in [false, true] {
            let first = open(&maze, "/admin/settings", json);
            for link in first.links.iter().filter(|link| !link.contains('?') || link.contains("post=")) {
                let page = open(&maze, link, json);
                let (path, query) = link.split_once('?').unwrap_or((link, ""));
                let later = maze.page(&normalize_path(path).expect("path"), query, json, NOW_MS + 86_400_000);
                // Only the way to the next newer one may have changed.
                let alike = page.body.as_str().split(['<', ',']).zip(later.body.as_str().split(['<', ','])).filter(|(a, b)| a == b).count();
                let parts = page.body.as_str().split(['<', ',']).count();
                assert!(alike * 100 >= parts * 60 || name.starts_with("camouflage"), "{name} {link}: {alike} of {parts}\n{}\n{}", page.body.as_str(), later.body.as_str());
            }
        }
    }
}

#[test]
fn a_link_leads_to_what_it_names() {
    for node in [3u8, 58, 201, 77] {
        // A post in the list of the administration, in its editor, on the site and in the REST API.
        let wordpress = maze(node, MazeTemplate::Wordpress);
        let list = open(&wordpress, "/wp-admin/edit.php?paged=3", false);
        let edit = &list.links[1];
        let title = list.body.as_str().split(&format!("{}\" aria-label=\"&#8220;", edit.replace('&', "&amp;"))).nth(1).and_then(|rest| rest.split("&#8221;").next()).expect("title in the list");
        let editor = open(&wordpress, edit, false);
        assert!(editor.body.as_str().contains(&format!("value=\"{title}\"")), "{title}: {}", editor.body.as_str());
        let id: u64 = edit.trim_start_matches("/wp-admin/post.php?post=").split('&').next().and_then(|id| id.parse().ok()).expect("id");
        let on_site = editor.links.iter().find(|link| !link.starts_with("/wp-admin")).expect("permalink");
        assert!(open(&wordpress, on_site, false).body.as_str().contains(&format!("{title} &#8211; shop.example</title>")), "{on_site}");
        let rest = open(&wordpress, &format!("/wp-json/wp/v2/posts/{id}"), true);
        let rest: serde_json::Value = serde_json::from_str(rest.body.as_str()).expect("post");
        assert_eq!(rest["id"], id);
        assert_eq!(rest["title"]["rendered"].as_str().map(|t| t.replace('&', "&amp;")).as_deref(), Some(title));
        // The rows of a list, and the page of one.
        for template in [MazeTemplate::Enterprise, MazeTemplate::Admin] {
            let maze = maze(node, template);
            let list = open(&maze, "/orders", true);
            let list: serde_json::Value = serde_json::from_str(list.body.as_str()).expect("list");
            let row = list.as_object().and_then(|all| all.values().find_map(serde_json::Value::as_array)).expect("rows")[2].as_object().expect("row").clone();
            let link = row.values().filter_map(|value| value.as_str()).find(|value| value.starts_with('/')).expect("link");
            let one: serde_json::Value = serde_json::from_str(open(&maze, link, true).body.as_str()).expect("one");
            for (name, value) in &row { assert_eq!(&one[name], value, "{template:?} {link} {name}"); }
        }
        // A type names itself.
        for template in [MazeTemplate::OpenApi, MazeTemplate::Graphql] {
            let maze = maze(node, template);
            for link in open(&maze, "/", false).links {
                let name = link.rsplit('/').next().and_then(|name| name.split('.').next()).expect("name").to_owned();
                assert!(open(&maze, &link, false).body.as_str().contains(&format!("<h1>{name}</h1>")), "{link}");
                assert!(open(&maze, &link, true).body.as_str().contains(&format!("\"{name}\"")), "{link}");
            }
        }
    }
}

#[test]
fn pages_go_on_where_the_last_one_ended() {
    for node in [3u8, 58, 201, 77] {
        let maze = maze(node, MazeTemplate::Enterprise);
        let (mut seen, mut at) = (BTreeSet::new(), "/orders".to_owned());
        for _ in 0..5 {
            let page = open(&maze, &at, true);
            let (next, rows) = page.links.split_last().expect("links");
            for row in rows { assert!(seen.insert(row.clone()), "{row} twice"); }
            at.clone_from(next);
        }
        let ids: Vec<u64> = seen.iter().filter_map(|link| link.rsplit('/').next()?.parse().ok()).collect();
        let steps: BTreeSet<u64> = { let mut ids = ids.clone(); ids.sort_unstable(); ids.windows(2).map(|two| two[1] - two[0]).collect() };
        assert_eq!((ids.len(), steps.len()), (seen.len(), 1), "a gap between pages: {seen:?}");
    }
}

#[test]
fn no_page_knows_the_future_and_the_first_one_is_not_old() {
    let days = |text: &str| -> Vec<String> {
        let digits = |part: &[u8]| part.iter().enumerate().all(|(at, b)| if matches!(at, 4 | 7) { matches!(b, b'-' | b'/') } else { b.is_ascii_digit() });
        text.as_bytes().windows(10).filter(|part| part.starts_with(b"20") && digits(part)).map(|part| String::from_utf8_lossy(part).replace('/', "-")).collect()
    };
    for (name, maze) in mazes().into_iter().filter(|(name, _)| !name.starts_with("OpenApi") && !name.starts_with("Graphql")) {
        for json in [false, true] {
            for path in ["/admin/settings", "/wp-admin/edit.php"] {
                let mut seen = days(open(&maze, path, json).body.as_str());
                assert!(!seen.is_empty(), "{name} {path}");
                seen.sort();
                assert!(seen.iter().all(|day| day.as_str() <= "2026-12-30"), "{name}: {seen:?}");
                assert!(seen.last().is_some_and(|day| day.as_str() >= "2026-12-28"), "{name}: {seen:?}");
            }
        }
    }
}

#[test]
fn hostile_paths_are_neither_repeated_nor_left_without_a_page() {
    for (name, maze) in mazes() {
        for path in ["/etc/shadow", "/dev/tcp/1.2.3.4/4444", "/dev/tcp", "/.ssh/id_rsa", "/bash/-i", "/%3Cscript%3Ealert(1)", "/a/b/c/d/e/f/g/h", "/99999999999999999999999", "/orders/18446744073709551615"] {
            for json in [false, true] {
                let page = open(&maze, path, json);
                assert!(page.body.as_str().len() > 60, "{name} {path}: {}", page.body.as_str());
                assert!(!page.body.as_str().contains("/dev/tcp") && !page.body.as_str().contains("alert(1)"), "{name} {path}");
            }
        }
        for query in ["page=0", "paged=99999999999", "page=-1", "paged=", "post=1", "post=abc", "=", "&&", "page=18446744073709551615"] {
            assert!(maze.page(&normalize_path("/wp-admin/post.php").expect("path"), query, false, NOW_MS).body.as_str().len() > 60, "{name} {query}");
        }
        assert!(maze.page(&normalize_path("/orders").expect("path"), "", true, 0).body.as_str().len() > 60, "{name} without a clock");
    }
}

/// The pages say what a program is, not who wrote the trap, and two nodes do not use the same words.
#[test]
fn nothing_names_the_trap_and_nodes_differ() {
    let mut titles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in 0..12u8 {
        for template in ALL {
            let page = open(&maze(node.wrapping_mul(37).wrapping_add(5), template), "/", false);
            let text = page.body.as_str().to_ascii_lowercase();
            for word in ["haldir", "honeypot", "decoy", "tarpit", "canary", "maze"] { assert!(!text.contains(word), "{template:?}: {word}"); }
            titles.entry(format!("{template:?}")).or_default().insert(text);
        }
    }
    for (template, texts) in titles { assert_eq!(texts.len(), 12, "{template}"); }
}

#[test]
fn wordpress_sends_the_headers_that_belong_to_the_page() {
    let maze = maze(58, MazeTemplate::Wordpress);
    let header = |page: &TarpitResponse, name: &str| page.headers.iter().filter(|(n, _)| *n == name).map(|(_, value)| value.clone()).collect::<Vec<_>>();
    let list = open(&maze, "/wp-json/wp/v2/posts?page=2", true);
    let total: u64 = header(&list, "x-wp-total")[0].parse().expect("total");
    assert_eq!(header(&list, "x-wp-totalpages"), [total.div_ceil(10).to_string()]);
    assert_eq!(header(&list, "link"), ["<https://shop.example/wp-json/>; rel=\"https://api.w.org/\"", "<https://shop.example/wp-json/wp/v2/posts?page=3>; rel=\"next\""]);
    assert!(open(&maze, "/wp-admin/edit.php", false).headers.is_empty());
    let front = open(&maze, "/", false);
    assert_eq!(header(&front, "link").len(), 1);
    assert!(front.body.as_str().contains("<link rel=\"https://api.w.org/\" href=\"https://shop.example/wp-json/\" />"), "{}", front.body.as_str());
}
