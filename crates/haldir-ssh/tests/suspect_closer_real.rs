//! The visitor of `suspect_real.rs` looks a second time, at what fits together only if somebody
//! thought of it, and at what the node does for him before he has logged in.

mod machine;
mod suspect;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, HashAlg};
use russh::{Preferred, client};
use suspect::{Exchanges, Node, offered_with_rsa};
use tokio::sync::mpsc;

const VISITOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 23);

/// A client that takes nothing but the host key that costs the server the most.
async fn rsa_client(node: &Node) -> (client::Handle<Exchanges>, mpsc::Receiver<()>) {
    assert_eq!(offered_with_rsa(node, VISITOR).await["host key"].len(), 4);
    let preferred = Preferred { key: vec![Algorithm::Rsa { hash: Some(HashAlg::Sha512) }].into(), ..Preferred::default() };
    let config = Arc::new(client::Config { preferred, ..client::Config::default() });
    let (tell, mut done) = mpsc::channel(4);
    let session = client::connect_stream(config, node.connect(VISITOR).await, Exchanges(tell)).await.expect("ssh");
    done.recv().await.expect("the first exchange");
    (session, done)
}

/// False once the server has hung up.
async fn exchange_again(session: &client::Handle<Exchanges>, done: &mut mpsc::Receiver<()>) -> bool {
    session.rekey_soon().await.is_ok()
        && tokio::time::timeout(Duration::from_secs(10), done.recv()).await.expect("neither an answer nor the end").is_some()
}

/// Each one is a signature, which costs the server far more than the client.
#[tokio::test]
async fn new_keys_before_the_login_come_to_an_end() {
    let node = Node::start(1, None);
    let (session, mut done) = rsa_client(&node).await;
    let mut again = 0;
    while again < 50 && exchange_again(&session, &mut done).await {
        again += 1;
    }
    assert!((3..=10).contains(&again), "{again} further key exchanges without a login");

    // A client that does it a few times is let in, and may go on afterwards.
    let (mut session, mut done) = rsa_client(&node).await;
    for _ in 0..3 {
        assert!(exchange_again(&session, &mut done).await);
    }
    let (user, password) = node.service_login();
    assert!(session.authenticate_password(user, password).await.expect("auth").success());
    for _ in 0..12 {
        assert!(exchange_again(&session, &mut done).await);
    }
    assert!(session.channel_open_session().await.is_ok());
    node.stop().await;
}
