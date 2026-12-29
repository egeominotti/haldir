//! The certificate that visitors see: what `haldir doctor` says about it, and until when it is valid.

use haldir_core::HaldirConfig;
use haldir_http::{check_certificate_and_key, pem_cert_serial_and_not_after};

use crate::doctor_cmd::DoctorCheck;
use crate::runtime_wiring::now_unix_ms;

const DAY: i64 = 86_400;
/// Certificates are renewed when a third of their time is left: 30 days of 90, 15 of 45. With less than this, that
/// has not happened.
const RENEWAL_IS_LATE: i64 = 10 * DAY;

fn files(cfg: &HaldirConfig) -> Option<(&str, &str)> {
    Some((cfg.http.tls_cert_path.as_deref()?.trim(), cfg.http.tls_key_path.as_deref()?.trim()))
}

/// For `haldir doctor`: whether the daemon could start with the files that are there now, and how long they last.
pub(crate) fn check_site_certificate(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>, healthy: &mut bool) {
    let Some((cert, key)) = files(cfg) else { return };
    let check = judge(cert, key, (now_unix_ms() / 1_000) as i64);
    *healthy &= check.status != "fail";
    checks.push(check);
}

fn judge(cert: &str, key: &str, now: i64) -> DoctorCheck {
    let (status, detail) = if let Err(err) = check_certificate_and_key(cert, key) {
        ("fail", format!("the daemon cannot start with these files, and refuses a reload: {err}"))
    } else {
        match pem_cert_serial_and_not_after(cert).map(|(_, end)| end - now) {
            None => ("warn", format!("valid files, but it is unknown when the certificate ends (cert={cert})")),
            Some(left) if left <= 0 => ("fail", format!("the certificate has EXPIRED, browsers refuse the site (cert={cert})")),
            Some(left) if left < RENEWAL_IS_LATE => {
                ("warn", format!("the certificate expires in {} day(s): was it renewed? (cert={cert})", left / DAY))
            }
            Some(left) => ("ok", format!("certificate and key match, valid for {} days (cert={cert}, key={key})", left / DAY)),
        }
    };
    DoctorCheck { name: "tls", status, detail }
}

/// Tells Prometheus when the certificate in use ends. To be called once the listeners have taken the files, so that a
/// renewed one that was never loaded does not count.
pub(crate) fn publish_end_of_certificate(cfg: &HaldirConfig) {
    if let Some((_, end)) = files(cfg).and_then(|(cert, _)| pem_cert_serial_and_not_after(cert)) {
        metrics::gauge!("haldir_tls_certificate_expiry_timestamp_seconds").set(end as f64);
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::peer_pki::{PeerInitTlsOptions, parse_node_spec, run_peer_init_tls};

    #[test]
    fn doctor_sees_what_visitors_and_the_next_start_would() {
        let dir = TempDir::new().expect("tempdir");
        let out = run_peer_init_tls(&PeerInitTlsOptions {
            out_dir: dir.path().join("pki"),
            nodes: ["a=127.0.0.1", "b=127.0.0.1"].map(|node| parse_node_spec(node).expect("node")).to_vec(),
            days: 90,
            generate_secret: false,
            force: true,
        }).expect("certificates");
        let (a, b, now) = (&out.nodes[0], &out.nodes[1], (now_unix_ms() / 1_000) as i64);
        let at = |days: i64| judge(&a.cert_path, &a.key_path, now + days * DAY);
        assert_eq!(at(0).status, "ok", "{}", at(0).detail);
        assert_eq!(at(75).status, "ok", "15 days left are the usual moment to renew: {}", at(75).detail);
        assert_eq!(at(82).status, "warn", "{}", at(82).detail);
        assert_eq!(at(91).status, "fail", "{}", at(91).detail);
        assert!(at(91).detail.contains("EXPIRED"), "{}", at(91).detail);
        let other = judge(&a.cert_path, &b.key_path, now);
        assert_eq!(other.status, "fail", "the key of another certificate: {}", other.detail);
        assert_eq!(judge("/nowhere.crt", &a.key_path, now).status, "fail");
    }
}
