//! Pages that Haldir adds to a site, and the internal API that its decoys lead to.

use std::collections::BTreeSet;

use haldir_core::decoys::{Archive, Links, Page, Step, Token, api_root, archive_name, archive_pin, archive_text, export_link, internal_api, render_page};
use haldir_core::{CanaryEngine, Company, KeyRing, PassiveOnlySanitizer, ReaderKeys, Story};

const NOW_MS: u64 = 1_803_892_662_000;
const ORIGIN: &str = "https://shop.example";
const NODES: u8 = 60;
const PAGES: [Page; 10] = [Page::Front, Page::Sitemap, Page::AgentCard, Page::Llms, Page::SourceMap, Page::OpenApi, Page::Graphql, Page::Staff, Page::Settings, Page::WordpressUsers];

struct Node { company: Company, keys: ReaderKeys, trap: String }

fn node(n: u8) -> Node {
    let secret = [n; 32];
    let (company, mut engine) = (Company::of(&secret), CanaryEngine::new(KeyRing::new(1, [n ^ 0x5A; 32], Vec::new()), Vec::new()));
    engine.set_aws_account(company.account);
    let trap = export_link(&company, "TOKEN");
    Node { keys: ReaderKeys::of(&engine, &secret, [203, 0, 113, 9].into()), company, trap }
}

impl Node {
    fn story(&self) -> Story<'_> { Story { company: &self.company, keys: &self.keys, now_ms: NOW_MS, origin: ORIGIN } }

    fn page(&self, page: Page) -> String {
        let links = Links { trap: &self.trap, authors: ["0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"], challenge: "/check/1", comment: "<!-- c -->" };
        let answer = render_page(page, "/static/js/main.chunk.js.map", &links, &self.story());
        assert!(answer.body.as_str().len() > 60, "{page:?} was refused: {}", answer.body);
        answer.body.as_str().to_owned()
    }

    fn json(&self, page: Page) -> serde_json::Value { serde_json::from_str(&self.page(page)).unwrap_or_else(|err| panic!("{page:?}: {err}")) }
}

#[test]
fn every_page_passes_the_sanitizer_and_leads_into_the_trap() {
    for n in 0..NODES {
        let node = node(n);
        for page in PAGES {
            let text = node.page(page);
            assert!(PassiveOnlySanitizer::sanitize(&text, ORIGIN).is_ok());
            let leads = text.contains(&node.trap) || matches!(page, Page::Front | Page::Settings | Page::WordpressUsers);
            assert!(leads, "{page:?}: {text}");
        }
        for page in [Page::AgentCard, Page::SourceMap, Page::OpenApi, Page::Graphql, Page::Staff, Page::Settings, Page::WordpressUsers] { node.json(page); }
        for (page, keys) in [(Page::SourceMap, [&node.keys.bearer, &node.keys.aws_secret]), (Page::OpenApi, [&node.keys.bearer, &node.keys.api_key]), (Page::Staff, [&node.keys.bearer, &node.keys.api_key]), (Page::Settings, [&node.keys.bearer, &node.keys.aws_secret]), (Page::Graphql, [&node.keys.api_key, &node.keys.api_key])] {
            assert!(keys.iter().all(|key| node.page(page).contains(key.as_str())), "{page:?}");
        }
    }
}

#[test]
fn a_reader_of_source_maps_finds_no_mistake() {
    for n in 0..NODES {
        let map = node(n).json(Page::SourceMap);
        assert_eq!((map["version"].as_u64(), map["file"].as_str()), (Some(3), Some("static/js/main.chunk.js")));
        let sources: Vec<Vec<&str>> = map["sourcesContent"].as_array().expect("sources").iter().map(|text| text.as_str().expect("text").lines().collect()).collect();
        assert_eq!(map["sources"].as_array().map(Vec::len), Some(sources.len()));
        let (mut source, mut line, mut column, mut used) = (0i64, 0i64, 0i64, BTreeSet::new());
        for segment in map["mappings"].as_str().expect("mappings").split(',') {
            let numbers = read_vlq(segment);
            let [_, to_source, to_line, to_column] = numbers[..] else { panic!("{segment}") };
            (source, line, column) = (source + to_source, line + to_line, column + to_column);
            let text = sources[source as usize].get(line as usize).unwrap_or_else(|| panic!("line {line} of source {source}"));
            assert!(column >= 0 && !text[column as usize..].starts_with(' '), "{text:?} at {column}");
            used.insert(source);
        }
        assert_eq!(used.len(), sources.len());
    }
}

fn read_vlq(text: &str) -> Vec<i64> {
    let (mut out, mut value, mut shift) = (Vec::new(), 0i64, 0);
    for sign in text.bytes() {
        let digit = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|&s| s == sign).expect("sign") as i64;
        value |= (digit & 31) << shift;
        shift += 5;
        if digit & 32 == 0 { out.push(if value & 1 == 1 { -(value >> 1) } else { value >> 1 }); (value, shift) = (0, 0); }
    }
    out
}

#[test]
fn users_look_like_those_of_wordpress() {
    let node = node(4);
    let text = node.page(Page::WordpressUsers);
    assert!(text.starts_with("[{\"id\":") && text.contains("\"link\":\"https:\\/\\/shop.example\\/author\\/0123456789abcdef0123456789abcdef\\/\""), "{text}");
    let users = node.json(Page::WordpressUsers);
    let users = users.as_array().expect("list");
    assert!(users.len() == 2 && users[0]["id"].as_u64() < users[1]["id"].as_u64());
    assert_eq!(users[0]["name"], node.company.people[1].full_name());
    assert_eq!(users[0]["_links"]["self"][0]["targetHints"]["allow"][0], "GET");
}

/// Each answer leads to the next one.
#[test]
fn the_internal_api_leads_from_the_token_to_the_archive() {
    for n in 0..NODES {
        let node = node(n);
        let (company, story) = (&node.company, node.story());
        let made = haldir_core::Moment::at(NOW_MS / 1000 - 90_000);
        let name = archive_name(company, made);
        let archive = Archive { name: &name, len: 4_096, made };
        let ask = |path: &str, token: Token| internal_api(path, token, archive, &story);
        let root = api_root(company);

        let index = ask(&root, Token::Missing).expect("index");
        assert_eq!((index.step, index.status), (Step::Index, 200));
        let list = index.body.as_str().split(['"', ' ']).find(|part| part.starts_with(&root) && part.len() > root.len()).expect("a path to go on with").to_owned();
        for path in [list.clone(), format!("{list}/"), node.trap.clone(), format!("{list}/{name}")] {
            let locked = ask(&path, Token::Missing).expect("locked");
            assert_eq!((locked.step, locked.status), (Step::Locked, 401), "{path}");
            assert_eq!(locked.challenge, Some(format!("Bearer realm=\"{}\"", company.service)));
            assert!(locked.body.as_str().contains(".env"), "says nothing about where the token is: {}", locked.body);
            let wrong = ask(&path, Token::Unknown).expect("locked");
            assert!(wrong.challenge.is_some_and(|challenge| challenge.ends_with("error=\"invalid_token\"")) && wrong.body != locked.body);
        }
        // An app of the operator may have an address that begins the same.
        let noun = list.strip_prefix(&root).and_then(|rest| rest.strip_prefix('/')).expect("below the root");
        for other in [format!("{root}{noun}"), format!("{root}x"), format!("{root}/{noun}x"), format!("{list}/{name}/x")] { assert!(ask(&other, Token::Planted).is_none(), "{other}"); }
        // The name that the refusal gives is the one in the files.
        let env = haldir_core::render_exploit_decoy(haldir_core::ExploitTrapKind::SecretFileProbe, "/.env", &story);
        let named = env.body.as_str().lines().find(|line| line.ends_with(&node.keys.bearer)).and_then(|line| line.split('=').next()).expect("token").to_owned();
        assert!(ask(&list, Token::Missing).expect("locked").body.as_str().contains(&named), "{named}");

        let listed = ask(&list, Token::Planted).expect("listed");
        assert_eq!((listed.step, listed.status, listed.challenge), (Step::Listed, 200, None));
        serde_json::from_str::<serde_json::Value>(listed.body.as_str()).expect("JSON");
        assert!(listed.body.as_str().contains(&name) && listed.body.as_str().contains("pbkdf2"), "{}", listed.body);
        let fetched = ask(&format!("{list}/{name}"), Token::Planted).expect("fetched");
        assert_eq!((fetched.step, fetched.content_type), (Step::Fetched, "application/octet-stream"));

        for path in ["/", "/other", &format!("{root}x"), &format!("{root}/nothing"), &format!("{list}/a/b")] { assert!(ask(path, Token::Planted).is_none(), "{path}"); }
        let pin = archive_pin(company);
        assert!(pin.len() == 6 && pin.bytes().all(|digit| digit.is_ascii_digit()));
        assert!(archive_text(&story).as_str().contains(&node.keys.bearer));
    }
}

#[test]
fn names_and_wordings_differ_from_node_to_node() {
    let different = |of: &dyn Fn(&Node) -> String| (0..NODES).map(|n| of(&node(n))).collect::<BTreeSet<_>>().len();
    assert!(different(&|node| api_root(&node.company)) > 25);
    assert!(different(&|node| archive_pin(&node.company)) > 50);
    for page in PAGES { assert_eq!(different(&|node| node.page(page)), usize::from(NODES), "{page:?}"); }
}

/// The only addresses of other hosts that a decoy may name. They are no links.
#[test]
fn names_of_formats_are_no_links_and_nothing_else_gets_past() {
    for name in ["<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">", "{\"@context\":\"https://schema.org\",\"@type\":\"WebPage\"}", "<link rel=\"https://api.w.org/\" href=\"/wp-json/\" />"] {
        assert!(PassiveOnlySanitizer::sanitize(name, ORIGIN).is_ok(), "{name}");
    }
    for refused in [
        "<a href=\"http://www.sitemaps.org/schemas/sitemap/0.9\">", "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9/x\">", "<urlset xmlns=\"http://www.sitemaps.org.evil.test/schemas/sitemap/0.9\">",
        "<link rel=\"alternate\" href=\"https://api.w.org/\" />", "<link rel=\"https://api.w.org/x\" />", "<link rel=\"https://api.w.org.evil.test/\" />", "<a rel=https://api.w.org/ href=\"/\">",
        "{\"@context\":\"https://schema.org.evil.test\"}", "{\"url\":\"https://schema.org\"}", "{\"@context\":\"https://schema.org/x\"}", "<urlset xmlns=\"http://evil.test/schemas/sitemap/0.9\">", "http://www.sitemaps.org/schemas/sitemap/0.9", "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><loc>http://evil.test/</loc>",
    ] {
        assert!(PassiveOnlySanitizer::sanitize(refused, ORIGIN).is_err(), "{refused}");
    }
}
