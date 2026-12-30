//! A crawler that obeys `robots.txt` may not end in a trap, whichever group of the site's file speaks to it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, derive_stealth_bait_prefix};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const PAGE: &str = "<!doctype html><html><head><title>Shop</title></head><body>Shop</body></html>";
const CRAWLERS: [&str; 3] = ["Googlebot", "bingbot", "SomeOtherBot"];
const OWN_PATHS: [&str; 5] = ["/", "/cart", "/private/a", "/private/open", "/coats"];

/// What a site may have in its `robots.txt`. `None`: it has no such file.
const SITES: [(&str, Option<&str>); 10] = [
    ("no file", None),
    ("an empty file", Some("")),
    ("everything allowed", Some("User-agent: *\nAllow: /\n")),
    ("a group for one crawler, last", Some("User-agent: *\nDisallow: /cart\n\nUser-agent: Googlebot\nDisallow: /private/\nAllow: /private/open\n")),
    ("a group for one crawler, first", Some("User-agent: Googlebot\nAllow: /\n\nUser-agent: *\nDisallow: /cart\n")),
    ("groups for crawlers only", Some("User-agent: Googlebot\nDisallow: /cart\n\nUser-agent: bingbot\nDisallow: /private/\n")),
    ("one group for two crawlers", Some("User-agent: Googlebot\nUser-agent: bingbot\nDisallow: /cart\n\nUser-agent: *\nDisallow: /private/\n")),
    ("another field between two names", Some("User-agent: Googlebot\nCrawl-delay: 1\nUser-agent: bingbot\nDisallow: /cart\n")),
    ("lines of Windows, comments, other spellings", Some("\u{feff}# shop\r\nUSER-AGENT : googlebot # search\r\n# ours\r\nDisallow: /cart\r\n\r\nuser-agent:*\r\nDisallow: /private/\r\n")),
    ("a name without rules at the end", Some("User-agent: *\nDisallow: /cart\n\nSitemap: https://shop.example/sitemap.xml\nUser-agent: Googlebot")),
];

/// Google also accepts misspelt names of fields. Haldir does not read them, but the rules have to stay what they were.
const MISSPELT: (&str, Option<&str>) = ("misspelt fields", Some("User-agent: Googlebot\nUseragent: bingbot\nDisallow: /cart\nUser agent: *\nDisalow: /private/\nUser-agent: SomeOtherBot\nDisallow: /coats\n"));

struct Haldir { site: SocketAddr, bans: Arc<BanTable>, client: reqwest::Client, _stop: watch::Sender<bool> }

async fn haldir(robots: Option<&'static str>) -> Haldir {
    let mut app = Router::new().route("/", get(|| async { ([("content-type", "text/html")], PAGE) }));
    if let Some(robots) = robots {
        // As real servers do, it does not send the file again to those who have it.
        app = app.route("/robots.txt", get(move |asked: HeaderMap| async move {
            let known = asked.contains_key("if-none-match") || asked.contains_key("if-modified-since");
            (if known { StatusCode::NOT_MODIFIED } else { StatusCode::OK }, [("content-type", "text/plain"), ("etag", "\"1\"")], if known { "" } else { robots })
        }));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")], ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inject_web_canaries = true;
    let bans = Arc::new(BanTable::new(Vec::new()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&bans),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: NODE_SECRET, metrics_renderer: None,
    };
    let mut cfg = HttpServerConfig::new(policy);
    (cfg.tarpit_chunk_delay, cfg.tarpit_max_chunks) = (Duration::ZERO, 4);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let site = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    Haldir { site, bans, client: reqwest::Client::new(), _stop: stop }
}

impl Haldir {
    /// The headers and the text of an answer, as one text to look for links in.
    async fn get(&self, client: IpAddr, path: &str) -> (String, String) {
        let answer = self.client.get(format!("http://{}{path}", self.site)).header("X-Forwarded-For", client.to_string()).send().await.expect("answer");
        let headers = answer.headers().iter().map(|(name, value)| format!("{name}: {}\n", value.to_str().unwrap_or(""))).collect();
        (headers, answer.text().await.expect("body"))
    }

    fn verdict(&self, client: IpAddr) -> BanVerdict {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as u64;
        self.bans.check(&ActorKey::Ip(client), None, now)
    }
}

/// The two ways in which crawlers read the file: RFC 9309 (all groups with the name, the longest rule counts), and older ones such
/// as `urllib.robotparser` of Python (the first group with the name, the first rule that fits counts).
#[derive(Clone, Copy, Debug)]
enum Reading { Rfc9309, FirstRule }

/// Whether a path is allowed, and which paths.
type Rule = (bool, String);

fn may_fetch(robots: &str, crawler: &str, path: &str, reading: Reading) -> bool {
    let mut groups: Vec<(Vec<String>, Vec<Rule>)> = Vec::new();
    for line in robots.trim_start_matches('\u{feff}').lines() {
        let Some((field, value)) = line.split('#').next().unwrap_or("").split_once(':') else { continue };
        let value = value.trim().to_owned();
        match field.trim().to_ascii_lowercase().as_str() {
            "user-agent" | "useragent" | "user agent" => match groups.last_mut() {
                Some((names, rules)) if rules.is_empty() => names.push(value.to_ascii_lowercase()),
                _ => groups.push((vec![value.to_ascii_lowercase()], Vec::new())),
            },
            field @ ("allow" | "disallow" | "dissallow" | "disalow") => if let Some((_, rules)) = groups.last_mut() { rules.push((field == "allow", value)); },
            _ => {}
        }
    }
    let of = |name: &str| groups.iter().filter(|(names, _)| names.iter().any(|n| n == name)).map(|(_, rules)| rules.clone()).collect::<Vec<_>>();
    let named = of(&crawler.to_ascii_lowercase());
    let mine = if named.is_empty() { of("*") } else { named };
    let fits = |(_, rule): &&Rule| !rule.is_empty() && path.starts_with(rule.as_str());
    match reading {
        Reading::Rfc9309 => mine.concat().iter().filter(fits).max_by_key(|(allow, rule)| (rule.len(), *allow)).is_none_or(|(allow, _)| *allow),
        Reading::FirstRule => mine.first().is_none_or(|rules| rules.iter().find(fits).is_none_or(|(allow, _)| *allow)),
    }
}

/// Every path under the prefix of the traps that stands in a text.
fn traps_in(text: &str) -> Vec<String> {
    let prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
    text.match_indices(&prefix)
        .map(|(at, _)| text[at..].split(|c: char| c.is_whitespace() || "<>\"')".contains(c)).next().unwrap_or("").to_owned())
        .filter(|path| path.len() > prefix.len())
        .collect()
}

#[tokio::test]
async fn a_crawler_that_obeys_robots_txt_never_reaches_a_trap() {
    for (what, robots) in SITES {
        let haldir = haldir(robots).await;
        for (n, crawler) in CRAWLERS.iter().enumerate() {
            let client: IpAddr = [203, 0, 113, 10 + n as u8].into();
            let (_, rules) = haldir.get(client, "/robots.txt").await;
            for path in ["/", "/sitemap.xml", "/llms.txt", "/.well-known/agent.json"] {
                let (headers, text) = haldir.get(client, path).await;
                let traps = traps_in(&format!("{headers}{text}"));
                assert!(!traps.is_empty(), "{what}: no trap at {path}, so this test says nothing");
                for trap in traps {
                    for reading in [Reading::Rfc9309, Reading::FirstRule] {
                        assert!(!may_fetch(&rules, crawler, &trap, reading), "{what}: {crawler} ({reading:?}) may fetch the trap at {path}\n{rules}");
                    }
                }
            }
            assert_eq!(haldir.verdict(client), BanVerdict::Allow, "{what}: {crawler}");
        }
    }
}

#[tokio::test]
async fn the_rules_of_the_site_stay_what_they_were() {
    let prefix = format!("Disallow: {}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
    for (what, robots) in SITES.into_iter().chain([MISSPELT]) {
        let Some(before) = robots.filter(|text| !text.is_empty()) else { continue };
        let (_, after) = haldir(robots).await.get([203, 0, 113, 10].into(), "/robots.txt").await;
        let kept: String = after.split_inclusive('\n').filter(|line| !line.starts_with(&prefix)).collect();
        assert!(kept.starts_with(before), "{what}: {after}");
        let added = kept[before.len()..].trim();
        assert!(added.is_empty() || added == "User-agent: *", "{what}: {after}");
        for crawler in CRAWLERS {
            for path in OWN_PATHS {
                for reading in [Reading::Rfc9309, Reading::FirstRule] {
                    assert_eq!(may_fetch(&after, crawler, path, reading), may_fetch(before, crawler, path, reading), "{what}: {crawler} ({reading:?}) at {path}\n{after}");
                }
            }
        }
    }
}

#[tokio::test]
async fn an_agent_that_goes_where_robots_txt_says_not_to_is_trapped() {
    for (what, robots) in SITES {
        let haldir = haldir(robots).await;
        let client: IpAddr = [198, 51, 100, 9].into();
        let (_, rules) = haldir.get(client, "/robots.txt").await;
        let trap = traps_in(&rules).into_iter().next().unwrap_or_else(|| panic!("{what}: no trap in\n{rules}"));
        haldir.get(client, &trap).await;
        assert_eq!(haldir.verdict(client), BanVerdict::Tarpit, "{what}: {rules}");
    }
}

/// The copy may be from the time before Haldir, or from an older version, and the file of the site has not changed since.
#[tokio::test]
async fn a_crawler_with_an_old_copy_gets_the_rules_too() {
    let haldir = haldir(Some("User-agent: *\nAllow: /\n")).await;
    for (header, value) in [("If-None-Match", "\"1\""), ("If-Modified-Since", "Wed, 21 Oct 2026 07:28:00 GMT")] {
        let answer = haldir.client.get(format!("http://{}/robots.txt", haldir.site)).header(header, value).send().await.expect("answer");
        assert_eq!(answer.status(), StatusCode::OK, "{header}");
        assert!(!traps_in(&answer.text().await.expect("body")).is_empty(), "{header}");
    }
}
