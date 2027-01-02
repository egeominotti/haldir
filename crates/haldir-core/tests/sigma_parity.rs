use haldir_core::{
    ExploitTrapKind, WafConfig, WafFindingKind, WafRequestView, detect_high_confidence_exploit,
    inspect_request,
};

#[test]
fn oast_callback_probe_catches_oob_domains_with_zero_fp() {
    for payload in [
        "/api/fetch?url=https://abc123.oast.pro/cb",
        "/api/fetch?url=http://oast.pro/cb",
        "/?url=oast.live",
        "/redirect?next=http://xyz.oast.live",
        "/webhook?cb=https://probe.interact.sh/hit",
        "/img?src=http://id99.burpcollaborator.net/x",
        "/ping?host=abc.dnslog.cn",
        "/check?u=https://test.ceye.io/r",
    ] {
        assert_eq!(
            detect_high_confidence_exploit(payload, &[]),
            Some(ExploitTrapKind::OastCallbackProbe),
            "must detect OAST callback in {payload}"
        );
    }

    assert_eq!(
        detect_high_confidence_exploit("/login", &[("referer", "https://cb1.oast.site/p")]),
        Some(ExploitTrapKind::OastCallbackProbe)
    );

    for clean in [
        "/products/toast.pro",
        "/blog/roast.live-coffee",
        "/docs/boast.site",
        "/search?q=interact.shrimp",
        "/articles/notinteract.sh",
        "/page/coast.online",
        "/about/our-ceye.io-like-name",
    ] {
        assert_eq!(
            detect_high_confidence_exploit(clean, &[]),
            None,
            "must NOT false-positive on clean URI {clean}"
        );
    }
}

#[test]
fn f5_bigip_icontrol_bash_probe_is_trapped() {
    assert_eq!(
        detect_high_confidence_exploit("/mgmt/tm/util/bash", &[]),
        Some(ExploitTrapKind::WebshellProbe)
    );
}

#[test]
fn suspicious_user_agent_catches_offensive_tools_and_base64_c2_with_zero_fp() {
    let cfg = WafConfig { enabled: true, protocol_anomalies: true, ..WafConfig::default() };

    for bad_ua in [
        "sqlmap/1.8.2#stable (https://sqlmap.org)",
        "Mozilla/5.00 (Nikto/2.5.0)",
        "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
        "gobuster/3.6",
        "ffuf/2.1.0-dev",
        "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
        "QWxsWW91ckJhc2VBcmVCZWxvbmdUb1VzMTIzNDU=",
    ] {
        let req = WafRequestView {
            method: "GET",
            path: "/",
            query: None,
            headers: &[("user-agent", bad_ua)],
            body: None,
            is_http10: false,
        };
        let finding = inspect_request(&cfg, &req).unwrap_or_else(|| panic!("must detect UA {bad_ua}"));
        assert_eq!(finding.kind, WafFindingKind::SuspiciousUserAgent);
    }

    for good_ua in [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "curl/8.7.1",
        "python-requests/2.32.3",
        "Go-http-client/2.0",
        "UptimeRobot/2.0",
        "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
    ] {
        let req = WafRequestView {
            method: "GET",
            path: "/",
            query: None,
            headers: &[("user-agent", good_ua)],
            body: None,
            is_http10: false,
        };
        assert_eq!(inspect_request(&cfg, &req), None, "must NOT flag benign UA {good_ua}");
    }
}
