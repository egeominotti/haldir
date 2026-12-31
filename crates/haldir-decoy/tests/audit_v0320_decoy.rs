//! Regression tests for confirmed decoy bugs DECOY-01..DECOY-04 (real loopback TCP & SQLite WAL).

mod visitor_support;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use visitor_support::mysql::{Mysql, read_greeting, read_packet, scramble, write_packet};
use visitor_support::postgres::{Postgres, error as pg_error, message, proof, read_message};
use visitor_support::{ANNA, Node, connect, send};

fn pg_startup_with_app(user: &str, database: &str, app_name: &str) -> Vec<u8> {
    let body = [
        &196_608u32.to_be_bytes()[..],
        format!("user\0{user}\0database\0{database}\0application_name\0{app_name}\0\0").as_bytes(),
    ]
    .concat();
    [&(body.len() as u32 + 4).to_be_bytes()[..], &body].concat()
}

async fn mysql_login_with_db(
    to: SocketAddr,
    user: &str,
    password: &str,
    db: Option<&str>,
) -> Result<(), String> {
    let mut stream = connect(ANNA, to).await;
    let (_, greeting) = read_packet(&mut stream).await.expect("greeting");
    let (_, salt) = read_greeting(&greeting);
    let proof = scramble(password, &salt);
    let flags: u32 = if db.is_some() { 0x0008_a209 } else { 0x0008_a201 };
    let mut hello = flags.to_le_bytes().to_vec();
    hello.extend_from_slice(&[0, 0, 0, 1, 45]);
    hello.extend_from_slice(&[0; 23]);
    hello.extend_from_slice(user.as_bytes());
    hello.push(0);
    hello.push(proof.len() as u8);
    hello.extend_from_slice(&proof);
    if let Some(db) = db {
        hello.extend_from_slice(db.as_bytes());
        hello.push(0);
    }
    hello.extend_from_slice(b"mysql_native_password\0");
    write_packet(&mut stream, 1, &hello).await;
    let (_, answer) = read_packet(&mut stream).await.expect("answer");
    if answer[0] == 0xff {
        let code = u16::from_le_bytes([answer[1], answer[2]]);
        Err(format!("{code} {}", String::from_utf8_lossy(&answer[3..])))
    } else {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn decoy_01_mysql_decimal_division_overflow_does_not_panic() {
    let node = Node::number(81);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    let err = maria
        .ask("SELECT 999999999999999999 / 0.00000000000000001")
        .await
        .expect_err("overflowing decimal division must fail gracefully");
    assert!(
        err.starts_with("1969 "),
        "expected MariaDB 1969 TooHard error instead of crash/close, got: {err}"
    );
    // Connection remains usable after the overflowed query.
    let ok = maria.must("SELECT 1 + 1").await;
    assert_eq!(ok.first(), ["2"]);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn decoy_02_elastic_clamps_output_protocol_and_never_echoes_malicious_token() {
    let mut saw_es7 = false;
    let mut saw_es8 = false;
    for num in 82u8..100 {
        let node = Node::number(num);
        let root_raw = send(ANNA, node.elastic, b"GET / HTTP/1.1\r\nHost: es:9200\r\nConnection: close\r\n\r\n").await;
        let root_text = String::from_utf8(root_raw).expect("utf8");
        let root_body = root_text.split_once("\r\n\r\n").expect("http split").1;
        let root_json: serde_json::Value = serde_json::from_str(root_body).expect("root json");
        let is_7 = root_json["version"]["number"]
            .as_str()
            .expect("es version")
            .starts_with('7');
        saw_es7 |= is_7;
        saw_es8 |= !is_7;

        // Malicious protocol token must never be echoed on the response status line or body.
        let evil_req = b"GET / http://evil.example/exfil\r\nHost: es:9200\r\nConnection: close\r\n\r\n";
        let evil_raw = send(ANNA, node.elastic, evil_req).await;
        let evil_text = String::from_utf8(evil_raw).expect("utf8");
        let status_line = evil_text.lines().next().unwrap_or_default();
        assert!(
            status_line.starts_with("HTTP/1.1 "),
            "node {num} (es7={is_7}) echoed non-clamped protocol on status line: {status_line:?}"
        );
        assert!(
            !evil_text.contains("evil.example"),
            "node {num} (es7={is_7}) leaked unsanitized protocol token: {evil_text:?}"
        );

        // HTTP/1.0 stays HTTP/1.0; HTTP/2.0 clamps to HTTP/1.1.
        let r10 = String::from_utf8(
            send(ANNA, node.elastic, b"GET / HTTP/1.0\r\nHost: es:9200\r\n\r\n").await,
        )
        .expect("utf8");
        assert!(r10.starts_with("HTTP/1.0 "), "expected HTTP/1.0 response, got: {r10:?}");

        let r20 = String::from_utf8(
            send(ANNA, node.elastic, b"GET / HTTP/2.0\r\nHost: es:9200\r\nConnection: close\r\n\r\n").await,
        )
        .expect("utf8");
        assert!(r20.starts_with("HTTP/1.1 "), "expected HTTP/2.0 clamped to HTTP/1.1, got: {r20:?}");

        node.stop().await;
        if saw_es7 && saw_es8 {
            break;
        }
    }
    assert!(saw_es7 && saw_es8, "expected to test both ES 7 and ES 8 nodes");
}

#[tokio::test(flavor = "multi_thread")]
async fn decoy_03_postgres_and_mysql_login_handshakes_sanitize_reflected_fields() {
    let node = Node::number(83);
    let evil = "http://evil.example/exfil";

    // 1. PostgreSQL refused user login must not echo unsanitized user string.
    let pg_bad_user = Postgres::login(ANNA, node.postgres, evil, "wrong", "postgres")
        .await
        .err()
        .expect("unknown malicious user must be refused");
    assert!(pg_bad_user.contains("C28P01"), "expected valid PG 28P01 error, got: {pg_bad_user}");
    assert!(
        !pg_bad_user.contains("evil.example"),
        "PG login refused error echoed unsanitized user: {pg_bad_user}"
    );

    // 2. PostgreSQL valid user + malicious database must not echo unsanitized database name.
    let pg_bad_db = Postgres::login(ANNA, node.postgres, "postgres", "postgres", evil)
        .await
        .err()
        .expect("unknown malicious db must be refused");
    assert!(pg_bad_db.contains("C3D000"), "expected valid PG 3D000 error, got: {pg_bad_db}");
    assert!(
        !pg_bad_db.contains("evil.example"),
        "PG login bad-db error echoed unsanitized database: {pg_bad_db}"
    );

    // 3. PostgreSQL valid login with malicious application_name must sanitize ParameterStatus.
    let mut stream = connect(ANNA, node.postgres).await;
    stream
        .write_all(&pg_startup_with_app("postgres", "postgres", evil))
        .await
        .expect("send startup");
    let mut settings = Vec::new();
    loop {
        let (tag, body) = read_message(&mut stream).await.expect("pg message");
        match (tag, body.get(..4)) {
            (b'R', Some([0, 0, 0, 5])) => {
                let ans = proof("postgres", "postgres", &body[4..8]) + "\0";
                stream.write_all(&message(b'p', ans.as_bytes())).await.expect("send pw");
            }
            (b'S', _) => {
                let text = String::from_utf8(body).expect("setting utf8");
                let trimmed = text.trim_end_matches('\0');
                let (k, v) = trimmed.split_once('\0').unwrap_or((trimmed, ""));
                settings.push((k.to_owned(), v.to_owned()));
            }
            (b'E', _) => panic!("unexpected PG error during valid login: {}", pg_error(&body)),
            (b'Z', _) => break,
            _ => {}
        }
    }
    let app_val = settings
        .iter()
        .find(|(k, _)| k == "application_name")
        .map(|(_, v)| v.as_str())
        .expect("application_name ParameterStatus present");
    assert!(
        !app_val.contains("evil.example"),
        "PG welcome ParameterStatus echoed unsanitized application_name: {app_val:?}"
    );

    // 4. MySQL refused user login must not echo unsanitized user string.
    let mysql_bad_user = mysql_login_with_db(node.mysql, evil, "wrong", None)
        .await
        .expect_err("unknown malicious mysql user must be refused");
    assert!(mysql_bad_user.starts_with("1045 "), "expected 1045 error, got: {mysql_bad_user}");
    assert!(
        !mysql_bad_user.contains("evil.example"),
        "MySQL login refused error echoed unsanitized user: {mysql_bad_user}"
    );

    // 5. MySQL valid user + malicious initial database must not echo unsanitized database name.
    let mysql_bad_db = mysql_login_with_db(node.mysql, "root", "", Some(evil))
        .await
        .expect_err("unknown malicious mysql db must be refused");
    assert!(mysql_bad_db.starts_with("1049 "), "expected 1049 error, got: {mysql_bad_db}");
    assert!(
        !mysql_bad_db.contains("evil.example"),
        "MySQL login bad-db error echoed unsanitized database: {mysql_bad_db}"
    );

    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn decoy_04_postgres_extended_parse_and_describe_do_not_leak_unshown_given_keys() {
    // First discover the deterministic credentials table and secret column on a throwaway node.
    let (creds_table, secret_col) = {
        let probe = Node::number(84);
        let db = probe.company.database.clone();
        let mut pg = Postgres::login(ANNA, probe.postgres, "postgres", "postgres", &db)
            .await
            .expect("probe login");
        let mut found = None;
        for table in pg
            .must("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
            .await
            .first()
        {
            let all = pg.must(&format!("SELECT * FROM {table}")).await;
            if let Some(pos) = all.rows.iter().find_map(|row| {
                row.iter()
                    .position(|cell| cell.as_deref().is_some_and(|c| c.contains("AKIA")))
            }) {
                found = Some((table, all.columns[pos].clone()));
                break;
            }
        }
        probe.stop().await;
        found.expect("credentials table with AKIA key")
    };

    // Fresh node with empty SQLite DB and identical schema.
    let node = Node::number(84);
    let db = node.company.database.clone();
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", &db)
        .await
        .expect("login");
    node.events_after(ANNA, 1).await;

    // 1. Extended Parse with non-42* error (22P02 invalid int cast): Parse ignores it and sends ParseComplete ('1').
    let cast_query = format!("SELECT {secret_col}::text::int FROM {creds_table}");
    let parse_sync = [
        message(b'P', format!("s_cast\0{cast_query}\0\0\0").as_bytes()),
        message(b'S', b""),
    ]
    .concat();
    pg.stream.write_all(&parse_sync).await.expect("send parse");
    let mut tags = Vec::new();
    loop {
        let (tag, _) = read_message(&mut pg.stream).await.expect("reply");
        tags.push(tag);
        if tag == b'Z' {
            break;
        }
    }
    assert_eq!(tags, vec![b'1', b'Z'], "Parse must ignore 22P02 and reply ParseComplete");
    let events_after_parse = node.events_after(ANNA, 2).await;
    assert!(
        events_after_parse.iter().all(|(_, keys)| keys.is_empty()),
        "Parse must NOT record given_keys when no key was sent on the wire: {events_after_parse:?}"
    );

    // 2. Extended Describe on that statement: Describe ignores errors and sends NoData ('n').
    let desc_sync = [message(b'D', b"Ss_cast\0"), message(b'S', b"")].concat();
    pg.stream.write_all(&desc_sync).await.expect("send describe");
    let mut desc_tags = Vec::new();
    loop {
        let (tag, _) = read_message(&mut pg.stream).await.expect("desc reply");
        desc_tags.push(tag);
        if tag == b'Z' {
            break;
        }
    }
    assert_eq!(desc_tags, vec![b't', b'n', b'Z'], "Describe must reply ParameterDescription + NoData");
    tokio::time::sleep(Duration::from_millis(250)).await;
    let events_after_describe = node.events(ANNA).await;
    assert!(
        events_after_describe.iter().all(|(_, keys)| keys.is_empty()),
        "Describe must NOT record given_keys: {events_after_describe:?}"
    );

    // 3. Positive control: Extended Parse that DOES emit a 42P01 error containing key material MUST record given_keys.
    let regclass_query = format!("SELECT {secret_col}::text::regclass FROM {creds_table}");
    let parse_err_sync = [
        message(b'P', format!("s_reg\0{regclass_query}\0\0\0").as_bytes()),
        message(b'S', b""),
    ]
    .concat();
    pg.stream.write_all(&parse_err_sync).await.expect("send regclass parse");
    let mut saw_error = false;
    loop {
        let (tag, body) = read_message(&mut pg.stream).await.expect("regclass reply");
        if tag == b'E' {
            assert!(pg_error(&body).contains("C42P01"), "expected 42P01 error");
            saw_error = true;
        }
        if tag == b'Z' {
            break;
        }
    }
    assert!(saw_error, "Parse must emit 42P01 error on the wire");
    let events_after_err = node.events_after(ANNA, 3).await;
    assert!(
        !events_after_err[0].1.is_empty(),
        "Parse MUST still record given_keys when a 42* error is written to the wire: {events_after_err:?}"
    );

    node.stop().await;
}
