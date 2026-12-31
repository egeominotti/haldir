use std::cell::Cell as Shared;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;

use crate::elastic::respond;
use crate::elastic_data::Cluster;
use crate::elastic_http::{Read, Request};
use crate::mysql_catalog::Maria;
use crate::mysql_reply::Session as MysqlSession;
use crate::persist::{DecoyState, ensure_decoy_canaries};
use crate::postgres_catalog::Pg;
use crate::postgres_facts::release;
use crate::postgres_reply::Session as PgSession;
use crate::redis::Talk as RedisTalk;
use crate::redis_data::entries;
use crate::redis_info::{info, last_save};
use crate::redis_store::Session as RedisSession;
use crate::sql_budget::Budget;
use crate::sql_data::Data;
use crate::sql_run::World;

const VISITOR: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

fn state_for(seed: u8) -> DecoyState {
    let secret = *blake3::hash(&[seed]).as_bytes();
    let engine = Arc::new(CanaryEngine::new(
        KeyRing::new(1, [0x42; 32], Vec::new()),
        Vec::new(),
    ));
    let (engine, canaries) = ensure_decoy_canaries(&engine, None, &secret);
    DecoyState::new(
        Arc::new(HaldirConfig::default()),
        Arc::new(BanTable::new(Vec::new())),
        engine,
        canaries,
        None,
        secret,
    )
}

#[test]
fn all_four_decoys_tolerate_1970_clock_and_backward_ntp() {
    for seed in 0u8..25 {
        let state = state_for(seed);
        let keys = state.keys_of(VISITOR);
        for now in [0u64, 1, 3_600, 86_400] {
            // 1. Redis
            let _ = last_save(&state.company, now);
            let redis_entries = entries(&state.company, &keys, now * 1_000);
            let _ = info(&state, &[], &redis_entries);
            let mut rtalk = RedisTalk {
                session: RedisSession::new(1, "127.0.0.1:4000".to_owned(), now),
                keys: keys.clone(),
            };
            let _ = rtalk.answer(&state, &["LASTSAVE".to_owned()], now * 1_000);
            let _ = rtalk.answer(&state, &["INFO".to_owned()], now * 1_000);

            // 2. MySQL / MariaDB (catalog + sql_secrets)
            let m_session = MysqlSession {
                user: "root".to_owned(),
                password: String::new(),
                host: VISITOR.to_string(),
                port: 4000,
                connection: 1,
                database: Some(state.company.database.clone()),
                in_transaction: false,
                commands: 0,
                failed: None,
            };
            let m_budget = Budget::default();
            let maria = Maria {
                state: &state,
                session: &m_session,
                data: Data { company: &state.company, keys: &keys, now, maria: true },
                wait: Shared::new(Duration::ZERO),
                question: "SELECT * FROM information_schema.tables",
                budget: &m_budget,
            };
            let tables = maria
                .table(Some("information_schema"), "TABLES", 0)
                .expect("information_schema.TABLES at low epoch");
            assert!(!tables.rows.is_empty());
            for layout in maria.data.layouts() {
                let _ = maria.data.table(layout, 0);
            }

            // 3. PostgreSQL (pg_stat_activity, start/replay functions, sql_secrets)
            let p_session = PgSession {
                user: "postgres".to_owned(),
                password: "postgres".to_owned(),
                database: state.company.database.clone(),
                address: VISITOR,
                port: 4000,
                pid: 42,
                began: now,
                settings: Vec::new(),
                block: b'I',
            };
            let p_budget = Budget::default();
            let pg = Pg {
                state: &state,
                session: &p_session,
                data: Data { company: &state.company, keys: &keys, now, maria: false },
                release: release(&state.company),
                wait: Shared::new(Duration::ZERO),
                question: "SELECT * FROM pg_stat_activity",
                budget: &p_budget,
            };
            let activity = pg
                .table(Some("pg_catalog"), "pg_stat_activity", 0)
                .expect("pg_stat_activity at low epoch");
            assert!(!activity.rows.is_empty());
            let _ = pg.call("pg_postmaster_start_time", &[], 0).expect("postmaster start");
            let _ = pg.call("pg_conf_load_time", &[], 0).expect("conf load");
            let _ = pg.call("pg_last_xact_replay_timestamp", &[], 0).expect("last replay");
            for layout in pg.data.layouts() {
                let _ = pg.data.table(layout, 0);
            }

            // 4. Elasticsearch
            let cluster = Cluster::of(&state.company, &keys, now);
            assert!(!cluster.indices.is_empty());
            for idx in &cluster.indices {
                let _ = cluster.document(idx, 0);
            }
            let req = Read::Request(Request {
                method: "GET".to_owned(),
                target: "/_cat/indices?v".to_owned(),
                protocol: "HTTP/1.1".to_owned(),
                json: false,
                content_type: String::new(),
                body: String::new(),
                is_cut: false,
                keep_alive: false,
                any_page_can_send_it: false,
            });
            let sent = respond(&state, &keys, &req, now);
            assert!(!sent.bytes.is_empty());
        }
    }
}
