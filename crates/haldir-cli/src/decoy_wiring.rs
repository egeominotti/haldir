use std::net::SocketAddr;
use std::sync::Arc;

use haldir_core::{CanaryEngine, HaldirConfig};
use haldir_decoy::{
    DecoyDeps, DecoyError, DecoyReloadHandle, HaldirDecoyServer, register_decoy_canaries,
};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::error::CliError;
use crate::rehydrate::save_canary;

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DecoyBoundAddrs {
    pub(crate) redis: Option<SocketAddr>,
    pub(crate) mysql: Option<SocketAddr>,
    pub(crate) elasticsearch: Option<SocketAddr>,
    pub(crate) postgres: Option<SocketAddr>,
}

/// Registers deterministic AWS `AKIA` canaries for enabled `[decoy_services]` without
/// overriding previously revoked SQLite records.
pub(crate) async fn register_decoy_service_canaries(
    cfg: &HaldirConfig,
    node_secret: &[u8; 32],
    engine: &mut CanaryEngine,
    probe: &mut CanaryEngine,
    store: &SqliteStore,
) -> Result<(), CliError> {
    if !cfg.decoy_services.enabled {
        return Ok(());
    }
    let set = register_decoy_canaries(probe, node_secret);
    for canary in [
        &set.redis.aws_canary,
        &set.mysql.aws_canary,
        &set.elastic.aws_canary,
        &set.postgres.aws_canary,
    ] {
        if !engine.has_canary(canary.id) {
            engine.register_static(canary.clone());
            save_canary(store, canary).await?;
        }
    }
    Ok(())
}

/// Binds opt-in `[decoy_services]` TCP listeners (fail-closed) before spawning tasks.
pub(crate) fn bind_decoy_server(
    cfg: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    canary_engine: &Arc<CanaryEngine>,
    store: &SqliteStore,
    node_secret: [u8; 32],
) -> Result<Option<HaldirDecoyServer>, CliError> {
    if !cfg.decoy_services.enabled {
        return Ok(None);
    }
    let deps = DecoyDeps {
        ban_table: Arc::clone(ban_table),
        canary_engine: Arc::clone(canary_engine),
        store: Some(store.clone()),
        node_secret,
    };
    let server = HaldirDecoyServer::bind(cfg.clone(), deps).map_err(map_decoy_error)?;
    Ok(Some(server))
}

/// Spawns a bound [`HaldirDecoyServer`] into `tasks` and returns its bound listener addresses
/// plus its lock-free hot-reload handle.
pub(crate) fn spawn_decoy_server(
    server: Option<HaldirDecoyServer>,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> (DecoyBoundAddrs, Option<DecoyReloadHandle>) {
    let Some(server) = server else {
        return (DecoyBoundAddrs::default(), None);
    };
    let reload = server.reload_handle();
    let addrs = DecoyBoundAddrs {
        redis: server.redis_addr(),
        mysql: server.mysql_addr(),
        elasticsearch: server.elasticsearch_addr(),
        postgres: server.postgres_addr(),
    };
    let rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(err) = server.serve(rx).await {
            warn!(error = %err, "network decoy server exited with error");
        }
    }));
    (addrs, Some(reload))
}

fn map_decoy_error(err: DecoyError) -> CliError {
    match err {
        DecoyError::InvalidConfig(msg) => CliError::Config(msg),
        DecoyError::Bind { addr, source, .. } => CliError::io(addr, source),
        DecoyError::Io(source) => CliError::io("decoy-services", source),
    }
}

#[cfg(test)]
mod tests {
    use haldir_core::{DecoyServicesConfig, HaldirConfig, KeyRing};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::runtime::{HaldirRuntime, RuntimeOptions};
    use crate::secrets::LoadedSecrets;

    #[tokio::test]
    async fn runtime_starts_and_serves_opt_in_decoy_services() {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = HaldirConfig {
            shadow_mode: false,
            decoy_services: DecoyServicesConfig {
                enabled: true,
                redis_listen_addr: Some("127.0.0.1:0".to_owned()),
                mysql_listen_addr: Some("127.0.0.1:0".to_owned()),
                elasticsearch_listen_addr: Some("127.0.0.1:0".to_owned()),
                postgres_listen_addr: Some("127.0.0.1:0".to_owned()),
                max_connections: 16,
                max_connections_per_ip: 4,
                idle_timeout_secs: 5,
            },
            ..HaldirConfig::default()
        };
        cfg.http.enabled = false;
        cfg.ssh.enabled = false;
        cfg.storage.sqlite_path = dir.path().join("runtime-decoy.db").display().to_string();

        let secrets = LoadedSecrets {
            keyring: KeyRing::new(1, [0x55u8; 32], Vec::new()),
            ingest_secret: None,
            node_secret: [0x77u8; 32],
            webhook_secret: None,
            peer_secret: None,
            sentinel_secret: None,
            blocklist_feed_token: None,
            ml_dsa_keypair: None,
        };
        let rt = HaldirRuntime::start(
            cfg,
            secrets,
            RuntimeOptions { quiet: true, install_metrics: false },
        )
        .await
        .expect("start runtime");

        let redis_addr = rt.decoy_redis_addr().expect("redis bound");
        assert!(rt.decoy_mysql_addr().is_some());
        let elastic_addr = rt.decoy_elastic_addr().expect("elastic bound");
        let pg_addr = rt.decoy_postgres_addr().expect("postgres bound");

        let mut pg = TcpStream::connect(pg_addr).await.expect("connect postgres");
        pg.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).await.expect("write pg sslreq");
        let mut pg_reply = [0u8; 1];
        pg.read_exact(&mut pg_reply).await.expect("read pg sslresp");
        assert_eq!(&pg_reply, b"N");

        let mut stream = TcpStream::connect(redis_addr).await.expect("connect redis");
        stream.write_all(b"PING\r\nQUIT\r\n").await.expect("write ping");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("read pong");
        assert_eq!(String::from_utf8_lossy(&reply), "+PONG\r\n+OK\r\n");

        let mut es = TcpStream::connect(elastic_addr).await.expect("connect elastic");
        es.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("write es");
        let mut es_reply = Vec::new();
        es.read_to_end(&mut es_reply).await.expect("read es");
        let es_text = String::from_utf8_lossy(&es_reply);
        // Which version it plays follows from the node secret.
        assert!(es_text.contains("\"lucene_version\"") && es_text.contains("You Know, for Search"), "{es_text}");
        assert!(!es_text.to_ascii_lowercase().contains("haldir"));

        rt.shutdown().await.expect("shutdown runtime");
    }
}
