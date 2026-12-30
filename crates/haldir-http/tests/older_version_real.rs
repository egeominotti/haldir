//! What a node gave away before it was upgraded from version 0.3.18. The keys and links here come from the released program of that
//! version, started with this secret.

mod suspect_support;

use haldir_core::{ActorKey, DeploymentMode};
use haldir_enforce::BanVerdict;
use suspect_support::*;

const SECRET: [u8; 32] = [0x42; 32];
/// Where its robots.txt kept all crawlers out. Now that file names another folder.
const TRAP_LINK: &str = "/assets/v2/manifest/AcwiNKYItUbTB8pWWgI-Pnu__i2tuSkF0Q";
/// AWS keys from `/.env`, a cloud metadata request, a source map and `/internal/config`.
const AWS_KEYS: [&str; 4] = ["AKIAEZWFAAIG3YZQF5QH", "AKIAD33QZVXV6IOIJZNA", "AKIAB2DEH332YOEDFAEV", "AKIA2P67B4T5BVZ42MMT"];

fn is_banned(node: &Node, visitor: u8) -> bool {
    node.bans.check(&ActorKey::Ip([198, 51, 100, visitor].into()), None, now_ms()) != BanVerdict::Allow
}

/// Search engines know such links from the pages of the old version, and nothing tells them any more to keep away.
#[tokio::test]
async fn a_crawler_that_follows_an_old_trap_link_is_not_trapped() {
    let (app, client) = (serve_app().await, client());
    let node = node_of([SECRET; 2], DeploymentMode::Inline, app, None, |_| {}).await;
    let answer = send(node.get(&client, 1, TRAP_LINK)).await;
    assert_eq!((answer.status, answer.body), (404, format!("<pre>Cannot GET {TRAP_LINK}</pre>")));
    assert!(!is_banned(&node, 1));
    // Whoever keeps the old folder in the configuration keeps the rule for crawlers, and the trap with it.
    let kept = node_of([SECRET; 2], DeploymentMode::Inline, app, None, |cfg| cfg.http.bait_path_prefix = Some("/assets/v2/manifest".to_owned())).await;
    assert!(send(kept.get(&client, 1, "/robots.txt")).await.body.contains("Disallow: /assets/v2/manifest/\n"));
    send(kept.get(&client, 2, TRAP_LINK)).await;
    assert!(is_banned(&kept, 2));
    // Behind a proxy it is the same.
    let check = node_of([SECRET; 2], DeploymentMode::ForwardAuth, app, None, |_| {}).await;
    let ask = client.get(format!("http://{}/_haldir/check", check.check.expect("check"))).header("X-Forwarded-For", "198.51.100.3").header("X-Original-URI", TRAP_LINK);
    assert_eq!(send(ask).await.status, 200);
}

#[tokio::test]
async fn a_key_that_was_taken_before_the_upgrade_is_known_when_it_is_used() {
    let (app, client) = (serve_app().await, client());
    for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
        let node = node_of([SECRET; 2], mode, app, None, |_| {}).await;
        for (visitor, key) in (10..).zip(AWS_KEYS) {
            let signed = format!("AWS4-HMAC-SHA256 Credential={key}/20261230/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00");
            let answer = send(node.get(&client, visitor, "/").header("Authorization", signed)).await;
            assert_eq!((answer.status, is_banned(&node, visitor)), (403, true), "{mode:?} {key}");
        }
    }
}
