//! Several nodes with different secrets in front of one real app, and the eyes of a visitor who has read the source of Haldir
//! and compares them.
#![allow(dead_code)] // Each test program needs another part of it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::get;
use haldir_core::{ActorKey, CanaryEngine, Company, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const NODES: usize = 12;
/// A sentence that Haldir makes up may stand on two thirds of the nodes. With four wordings that never happens by chance.
const MOST: usize = 8;
pub const PAGE: &str = "<!doctype html><html><head><title>Shop of flowers</title></head><body><h1>Flowers</h1><a href=\"/cart\">Your cart</a></body></html>";

pub struct Node {
    pub secret: [u8; 32],
    pub site: SocketAddr,
    pub check: Option<SocketAddr>,
    pub bans: Arc<BanTable>,
    pub company: Company,
    pub engine: Arc<CanaryEngine>,
    _stop: watch::Sender<bool>,
}

pub struct Seen { pub status: u16, pub headers: HeaderMap, pub body: String }

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as u64
}

/// The app of the operator. Each of its answers names the framework, and what it does not have is a page of its own.
pub fn app() -> Router {
    let with = |kind: &'static str, body: &'static str| get(move || async move { ([("content-type", kind)], body) });
    let missing = |uri: Uri| async move { (StatusCode::NOT_FOUND, [("content-type", "text/html")], format!("<pre>Cannot GET {}</pre>", uri.path())) };
    let named = |mut answer: axum::response::Response| async move {
        answer.headers_mut().insert("x-powered-by", HeaderValue::from_static("Express"));
        answer.headers_mut().insert("server", HeaderValue::from_static("nginx"));
        answer
    };
    Router::new()
        .route("/", with("text/html; charset=utf-8", PAGE))
        .route("/stock.json", with("application/json", "{\"left\":3,\"colour\":\"red\"}"))
        .fallback(move |uri: Uri| async move { missing(uri).await.into_response() })
        .layer(axum::middleware::map_response(named))
}

pub async fn serve_app() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let addr = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app()).await; });
    addr
}

pub fn secret(n: usize) -> [u8; 32] { std::array::from_fn(|at| (n * 53 + at * 7 + 19) as u8) }

pub async fn node(n: usize, mode: DeploymentMode, app: SocketAddr, adjust: impl FnOnce(&mut HaldirConfig)) -> Node {
    node_with(n, mode, app, None, adjust).await
}

pub async fn node_with(n: usize, mode: DeploymentMode, app: SocketAddr, store: Option<haldir_storage::SqliteStore>, adjust: impl FnOnce(&mut HaldirConfig)) -> Node {
    node_of([secret(n), secret(n + 100)], mode, app, store, adjust).await
}

/// `secrets` are the one of the node and the one of its keys. In production they are the same.
pub async fn node_of([node_secret, keys]: [[u8; 32]; 2], mode: DeploymentMode, app: SocketAddr, store: Option<haldir_storage::SqliteStore>, adjust: impl FnOnce(&mut HaldirConfig)) -> Node {
    let mut policy = HaldirConfig { mode, shadow_mode: false, trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")], ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.upstream_url = Some(format!("http://{app}"));
    policy.http.allowed_origin = "https://shop.example".to_owned();
    (policy.http.exploit_traps, policy.http.wp_users_decoy) = (true, true);
    (policy.http.inject_web_canaries, policy.http.inject_json_canaries) = (true, true);
    adjust(&mut policy);
    let bans = Arc::new(BanTable::new(Vec::new()));
    let engine = Arc::new(CanaryEngine::new(KeyRing::new(1, keys, Vec::new()), Vec::new()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&bans), canary_engine: Arc::clone(&engine), store, llm: None, ingest_secret: None, node_secret, metrics_renderer: None,
    };
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (site, check) = (server.local_addr(), server.check_addr());
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    Node { secret: node_secret, site, check, bans, company: Company::of(&node_secret), engine, _stop: stop }
}

pub async fn nodes(mode: DeploymentMode, app: SocketAddr, adjust: impl Fn(&mut HaldirConfig)) -> Vec<Node> {
    let mut nodes = Vec::new();
    for n in 0..NODES { nodes.push(node(n, mode, app, &adjust).await); }
    nodes
}

pub fn client() -> reqwest::Client { reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().expect("client") }

pub async fn send(request: reqwest::RequestBuilder) -> Seen {
    let answer = request.send().await.expect("answer");
    Seen { status: answer.status().as_u16(), headers: answer.headers().clone(), body: answer.text().await.expect("body") }
}

impl Node {
    /// `visitor` is the last part of the address.
    pub fn get(&self, client: &reqwest::Client, visitor: u8, path: &str) -> reqwest::RequestBuilder {
        client.get(format!("http://{}{path}", self.site)).header("X-Forwarded-For", format!("198.51.100.{visitor}"))
    }

    pub fn tarpit(&self, visitor: u8) {
        let actor = ActorKey::Ip([198, 51, 100, visitor].into());
        self.ban(EnforcementAction::TarpitIp { actor, ttl_secs: 600 });
    }

    pub fn drop(&self, visitor: u8) { self.ban(EnforcementAction::DropIp { ip: [198, 51, 100, visitor].into(), ttl_secs: 600 }); }

    fn ban(&self, action: EnforcementAction) {
        let now = now_ms();
        self.bans.apply(&EnforcementCommand::new(action, None, 1, now, 600), now);
    }

    /// Everything that the invented company brings in, longest first.
    fn names(&self) -> Vec<String> {
        let c = &self.company;
        let mut names = vec![c.zone.clone(), c.name.clone(), c.region.to_owned(), c.account.to_string(), c.database.clone(), c.db_user.clone(), c.bucket.clone(), c.service.to_owned()];
        for machine in [&c.app, &c.db, &c.cache, &c.vault, &c.cluster] { names.extend([machine.name.clone(), machine.address.to_string()]); }
        for person in &c.people { names.extend([person.login.clone(), person.full_name(), person.first.to_owned(), person.last.to_owned()]); }
        names.sort_by_key(|name| std::cmp::Reverse(name.len()));
        names
    }

    /// The text cut into pieces, without keys and numbers, and with a `*` where the company has a name: a visitor who looks for
    /// the sentence does not mind the name in it.
    pub fn phrases(&self, text: &str) -> BTreeSet<String> {
        let mut text = text.to_owned();
        for name in self.names() { text = text.replace(&name, "*"); }
        phrases(&text)
    }
}

pub fn phrases(text: &str) -> BTreeSet<String> {
    let piece = |piece: &str| {
        let words: Vec<String> = piece.split_whitespace().map(|word| {
            let digits = word.bytes().filter(u8::is_ascii_digit).count();
            // A key, a hash or an id.
            if word.len() >= 16 && digits >= 3 && !word.contains('/') { return "#".to_owned(); }
            let mut out = String::new();
            for c in word.chars() { if c.is_ascii_digit() { if !out.ends_with('0') { out.push('0'); } } else { out.push(c); } }
            out
        }).collect();
        words.join(" ")
    };
    text.split(['<', '>', '"', '\n', '\t', '{', '}', '[', ']', ';', ',', '=']).map(piece)
        .filter(|p| p.chars().filter(char::is_ascii_alphabetic).count() >= 6)
        .filter(|p| p.contains([' ', '-', '_', '.', '/', '*', ':']) || p.chars().skip(1).any(|c| c.is_ascii_uppercase()))
        .collect()
}

/// Which made up phrases stand on too many nodes, for each surface. `real` is what the app or a real program says too.
pub fn alike(answers: &BTreeMap<String, Vec<BTreeSet<String>>>, real: impl Fn(&str, &str) -> bool) -> String {
    let mut out = String::new();
    for (surface, nodes) in answers {
        assert_eq!(nodes.len(), NODES, "{surface}");
        let mut count: BTreeMap<&str, usize> = BTreeMap::new();
        for phrase in nodes.iter().flatten() { *count.entry(phrase).or_default() += 1; }
        for (phrase, on) in count { if on > MOST && !real(surface, phrase) { out.push_str(&format!("{surface}: {phrase:?} on {on} of {NODES}\n")); } }
    }
    out
}
