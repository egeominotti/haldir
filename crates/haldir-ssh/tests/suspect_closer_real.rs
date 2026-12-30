//! The visitor of `suspect_real.rs` looks a second time, at what fits together only if somebody
//! thought of it, and at what the node does for him before he has logged in.

mod machine;
mod suspect;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryId, reader_key_ids};
use russh::keys::{Algorithm, HashAlg};
use russh::{Preferred, client};
use suspect::{Exchanges, Node, offered_with_rsa, type_until};
use tokio::net::TcpStream;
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

/// The shell opens files whose names nobody typed. What an event says is what stood on the screen.
#[tokio::test]
async fn an_event_names_the_keys_that_the_visitor_saw() {
    let node = Node::start(2, None);
    let [aws, token, password] = reader_key_ids(&node.secret, IpAddr::V4(VISITOR));
    let app = node.login(VISITOR, node.service_login()).await.app_folder().await;
    let above = app.rsplit_once('/').expect("a folder").0;
    let (all, none): (&[CanaryId], &[CanaryId]) = (&[aws, token, password], &[]);
    for (line, keys) in [
        (format!("cat {app}/config/*"), &[password][..]),
        (format!("cd {app}; cat .??*"), all),
        (format!("grep -ri aws_ac {above}"), &[aws]),
        (format!("grep -rih aws_secret {above}"), &[aws]),
        (format!("find {above} -type f -exec cat {{}} +"), all),
        (format!("cat {app}/READ*"), &[token]),
        (format!("cp {app}/config/d* /tmp/x; cat /tmp/x"), &[password]),
        // Noted down too, but nothing was shown.
        ("sudo -l".to_owned(), none),
        ("nc 10.0.0.1 22".to_owned(), none),
        ("cat /etc/hosts".to_owned(), none),
        (format!("cat {app}/.env > /dev/null"), none),
        (format!("grep -c . {app}/.env"), none),
    ] {
        let before = node.events().await.len();
        let mut visitor = node.login(VISITOR, node.service_login()).await;
        let shown = visitor.run(&line).await;
        let events = node.events().await;
        assert_eq!(events.len(), before + 1, "{line}: {shown}");
        let event = events.last().expect("an event");
        assert_eq!(event.given_keys, keys, "{line}: {shown}");
        assert!(event.record.reason.starts_with("lateral_movement:"), "{line}: {event:?}");
    }

    // An ordinary command leaves none, and a file that he reads again leaves no second one.
    let mut visitor = node.login(VISITOR, node.service_login()).await;
    let before = node.events().await.len();
    visitor.run("ls -la; id").await;
    for _ in 0..3 {
        visitor.run(&format!("cat {app}/config/*")).await;
    }
    assert_eq!(node.events().await.len(), before + 1);
    node.stop().await;
}

/// Many people come through a proxy that names nobody. A key that one of them was given would lead
/// from each of them to all the others.
#[tokio::test]
async fn a_proxy_that_names_nobody_is_given_no_keys() {
    let node = Node::start(3, None);
    let stream = TcpStream::connect(node.addr).await.expect("connect");
    let mut visitor = node.log_in_on(stream, node.service_login()).await;
    let app = visitor.app_folder().await;
    let env = visitor.run(&format!("cat {app}/.env")).await;
    let key = machine::aws_key_id(&env);
    visitor.run(&format!("echo {key}")).await;
    let events = node.events().await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|event| event.given_keys.is_empty()), "{events:?}");
    node.stop().await;
}

/// Whoever comes in with a stolen key has seen nothing yet.
#[tokio::test]
async fn a_thief_is_given_keys_when_he_reads_them() {
    let node = Node::start(4, None);
    let mut thief = node.login_as_thief(VISITOR).await;
    let events = node.events().await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].given_keys.is_empty(), "{events:?}");
    let app = thief.app_folder().await;
    thief.run(&format!("cat {app}/.e??")).await;
    let events = node.events().await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1].given_keys, reader_key_ids(&node.secret, IpAddr::V4(VISITOR)));
    node.stop().await;
}

/// Two windows of one person are two sessions on the machine, and each shows the other.
#[tokio::test]
async fn a_visitor_finds_his_other_sessions() {
    let node = Node::start(5, None);
    let mut first = node.login(VISITOR, node.service_login()).await;
    let window = first.open_terminal().await;
    let mut second = node.login(VISITOR, node.service_login()).await;
    let own = |text: &str| text.lines().filter(|line| line.contains(&VISITOR.to_string())).map(str::to_owned).collect::<Vec<_>>();

    let who = own(&second.type_in(&["who"]).await);
    assert!(who.len() == 2 && who[0].contains(" pts/0 ") && who[1].contains(" pts/1 "), "{who:?}");
    assert!(second.type_in(&["echo $SSH_TTY"]).await.contains("\n/dev/pts/1\n"));
    let w = second.type_in(&["w"]).await;
    assert!(own(&w)[0].ends_with(" -bash") && own(&w)[1].ends_with(" w"), "{w}");
    let last = own(&second.type_in(&["last"]).await);
    assert!(last.len() == 2 && last.iter().all(|line| line.ends_with("still logged in")), "{last:?}");
    // A command without a terminal is no line in `who`, but a session.
    let mut third = node.login(VISITOR, node.service_login()).await;
    assert_eq!(own(&third.run("who").await).len(), 2);
    assert_eq!(own(&third.run("w").await).len(), 3);
    third.leave().await;

    // Nobody else sees them.
    let mut stranger = node.login(Ipv4Addr::new(198, 51, 100, 24), node.service_login()).await;
    assert!(own(&stranger.run("w; last; ss -tn; cat /var/log/auth.log").await).is_empty());

    drop(window);
    first.leave().await;
    let started = std::time::Instant::now();
    let last = loop {
        let last = own(&second.type_in(&["last"]).await);
        if last.iter().any(|line| line.contains(" - ")) || started.elapsed() > Duration::from_secs(5) {
            break last;
        }
    };
    assert!(last[0].contains(" pts/1 ") && last[0].ends_with("still logged in"), "{last:?}");
    assert!(last[1].contains(" pts/0 ") && last[1].contains(" - "), "{last:?}");
    let log = second.run("cat /var/log/auth.log").await;
    assert_eq!(own(&log).len(), 3, "{log}");
    node.stop().await;
}

/// The people behind a proxy that names nobody do not see each other.
#[tokio::test]
async fn sessions_through_a_proxy_that_names_nobody_stay_apart() {
    let node = Node::start(6, None);
    let mut first = node.log_in_on(TcpStream::connect(node.addr).await.expect("connect"), node.service_login()).await;
    let _window = first.open_terminal().await;
    let mut second = node.log_in_on(TcpStream::connect(node.addr).await.expect("connect"), node.service_login()).await;
    let who = second.type_in(&["who"]).await;
    assert_eq!(who.matches("(127.0.0.1)").count(), 1, "{who}");
    node.stop().await;
}

/// `w` in one window says when he typed something in the other one.
#[tokio::test]
async fn the_other_window_is_idle_since_its_last_line() {
    let node = Node::start(7, None);
    let mut first = node.login(VISITOR, node.service_login()).await;
    let _window = first.open_terminal().await;
    let mut second = node.login(VISITOR, node.service_login()).await;
    let mut idle = async || {
        let w = second.type_in(&["w -h"]).await;
        let row = w.lines().find(|line| line.ends_with(" -bash")).unwrap_or_else(|| panic!("{w}")).to_owned();
        row.split_whitespace().nth(4).expect("a time").trim_end_matches('s').parse::<f64>().expect("seconds")
    };
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    assert!(idle().await >= 3.0);
    first.type_in(&["id"]).await;
    assert!(idle().await <= 1.0);
    node.stop().await;
}

/// bash names itself after how it was started, and the line if it was given a command.
#[tokio::test]
async fn an_error_begins_as_that_shell_writes_it() {
    let node = Node::start(8, None);
    let mut visitor = node.login(VISITOR, node.service_login()).await;
    for (line, error) in [
        ("cd /nope", "cd: /nope: No such file or directory"),
        ("boguscmd", "boguscmd: command not found"),
        ("boguscmd 2>&1", "boguscmd: command not found"),
        ("echo x > /nope/x", "/nope/x: No such file or directory"),
        ("echo x > /nope/x 2>&1", "/nope/x: No such file or directory"),
        ("ls > /nope/x", "/nope/x: No such file or directory"),
        ("ls | boguscmd", "boguscmd: command not found"),
        ("cd /root 2>/tmp/e; cat /tmp/e", "cd: /root: Permission denied"),
    ] {
        assert_eq!(visitor.run(line).await, format!("bash: line 1: {error}\n"), "{line}");
        let screen = visitor.type_in(&[line]).await;
        assert!(screen.contains(&format!("\n-bash: {error}\n")), "{line}: {screen}");
    }
    // Others name themselves.
    assert_eq!(visitor.run("cat /nope").await, "cat: /nope: No such file or directory\n");
    node.stop().await;
}

/// `sudo` asks in a terminal, and a password is not shown.
#[tokio::test]
async fn sudo_asks_for_the_password_in_a_terminal() {
    let node = Node::start(9, None);
    let (user, password) = node.service_login();
    let mut visitor = node.login(VISITOR, (user.clone(), password.clone())).await;
    let host = visitor.run("hostname").await.trim().to_owned();
    let mut window = visitor.open_terminal().await;
    let (ask, prompt) = (format!("[sudo] password for {user}: "), format!("{user}@{host}:~$ "));

    assert_eq!(type_until(&mut window, "sudo cat /etc/hosts\r", &ask).await, format!("sudo cat /etc/hosts\n{ask}"));
    assert_eq!(type_until(&mut window, "guess1\r", &ask).await, format!("\nSorry, try again.\n{ask}"));
    assert_eq!(type_until(&mut window, "guess2\r", &ask).await, format!("\nSorry, try again.\n{ask}"));
    assert_eq!(type_until(&mut window, "guess3\r", &prompt).await, format!("\nsudo: 3 incorrect password attempts\n{prompt}"));

    type_until(&mut window, "sudo id\r", &ask).await;
    assert_eq!(type_until(&mut window, "\x03", &prompt).await, format!("\nsudo: a password is required\n{prompt}"));
    type_until(&mut window, "sudo id\r", &ask).await;
    let refused = format!("Sorry, user {user} is not allowed to execute '/usr/bin/id' as root on {host}.\n{prompt}");
    assert_eq!(type_until(&mut window, &format!("{password}\r"), &prompt).await, format!("\n{refused}"));
    // It asks only once in a while.
    assert_eq!(type_until(&mut window, "sudo id\r", &prompt).await, format!("sudo id\n{refused}"));

    // What needs no password is not asked for, and no password is a line of the history.
    let history = type_until(&mut window, "sudo -l > /dev/null; history 9\r", &prompt).await;
    assert!(!history.contains(&password) && !history.contains("guess") && !history.contains("sudo] password"), "{history}");
    assert!(visitor.run("sudo id").await.starts_with("sudo: a terminal is required to read the password"));
    node.stop().await;
}

/// He tries a password that he has found, and that is worth as much as anywhere else.
#[tokio::test]
async fn a_planted_password_counts_when_sudo_asks() {
    let node = Node::start(10, None);
    let mut visitor = node.login(VISITOR, node.service_login()).await;
    let app = visitor.app_folder().await;
    let found = visitor.run(&format!("grep password {app}/config/database.yml")).await;
    let found = found.trim().rsplit(' ').next().expect("a password").trim_matches('"').to_owned();
    let mut window = visitor.open_terminal().await;
    let before = node.events().await.len();
    type_until(&mut window, "sudo su -\r", ": ").await;
    type_until(&mut window, &format!("{found}\r"), ": ").await;
    let events = node.events().await;
    // One for `sudo`, and one for the password.
    assert_eq!(events.len(), before + 2, "{found}: {events:?}");
    node.stop().await;
}

/// Whoever works on a machine leaves a history of commands that it has.
#[tokio::test]
async fn the_machine_knows_the_commands_of_its_history() {
    for number in 20..32 {
        let node = Node::start(number, None);
        for login in [node.service_login(), node.root_login()] {
            let mut visitor = node.login(VISITOR, login).await;
            let history = visitor.run("cat ~/.bash_history").await;
            assert!(history.lines().count() >= 8, "{history}");
            for line in history.lines().filter(|line| !matches!(*line, "exit" | "logout")) {
                let shown = visitor.type_in(&[line]).await;
                assert!(!shown.contains("not found") && !shown.contains("Permission denied\n"), "node {number}: {line}: {shown}");
            }
            let bashrc = visitor.run("cat ~/.bashrc").await;
            let typed = visitor.type_in(&["cd", "ll", "la"]).await;
            assert!(bashrc.contains("alias ll='ls -al'") && typed.contains(" .bash_history\n") && !typed.contains("not found"), "{typed}");
            for alias in bashrc.lines().filter_map(|line| line.strip_prefix("alias ")).filter_map(|alias| alias.split_once('=')) {
                let shown = visitor.type_in(&[alias.1.trim_matches('\'')]).await;
                assert!(!shown.contains("not found"), "node {number}: {alias:?}: {shown}");
            }
        }
        node.stop().await;
    }
}
