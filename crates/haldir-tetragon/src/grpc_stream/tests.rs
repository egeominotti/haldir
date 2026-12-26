use super::*;

/// A peer that is gone without a word is noticed only if the client asks from time to time.
#[test]
fn network_endpoints_notice_a_dead_peer() {
    for endpoint in ["http://10.0.0.7:54321", "https://tetragon.example.com:54321"] {
        let GrpcTarget::Network(ep) = parse_endpoint(endpoint).expect("valid") else {
            panic!("{endpoint} is not a network endpoint");
        };
        assert_eq!(ep.get_tcp_keepalive(), Some(Duration::from_secs(60)), "{endpoint}");
        assert_eq!(ep.get_tcp_keepalive_interval(), Some(Duration::from_secs(15)), "{endpoint}");
        assert_eq!(ep.get_tcp_keepalive_retries(), Some(4), "{endpoint}");
        assert_eq!(ep.get_connect_timeout(), Some(Duration::from_secs(10)), "{endpoint}");
    }
}
