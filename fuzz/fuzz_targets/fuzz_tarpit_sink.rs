#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    MazeTemplate, PassiveOnlySanitizer, SinkPayload, SinkSubmission, TETRIS_MAX_SCORE,
    TETRIS_TARGET_SCORE, TarpitSinkMode, TetrisState, decode_sink_token, derive_sink_actor_id,
    evaluate_tarpit_sink, normalize_path, tetris_apply_move,
};
use libfuzzer_sys::fuzz_target;

const ALLOWED_ORIGIN: &str = "https://example.com";
const ALL_MODES: [TarpitSinkMode; 4] = [
    TarpitSinkMode::Off,
    TarpitSinkMode::Stealth,
    TarpitSinkMode::Tetris,
    TarpitSinkMode::Adaptive,
];
const ALL_TEMPLATES: [MazeTemplate; 5] = [
    MazeTemplate::Enterprise,
    MazeTemplate::Wordpress,
    MazeTemplate::OpenApi,
    MazeTemplate::Graphql,
    MazeTemplate::Admin,
];

fn byte_at(data: &[u8], idx: usize) -> u8 {
    data.get(idx).copied().unwrap_or(0)
}

fn u16_le_at(data: &[u8], idx: usize) -> u16 {
    u16::from_le_bytes([byte_at(data, idx), byte_at(data, idx + 1)])
}

fuzz_target!(|data: &[u8]| {
    let mut node_secret = [0u8; 32];
    if !data.is_empty() {
        for (i, slot) in node_secret.iter_mut().enumerate() {
            *slot = data[i % data.len()];
        }
    }

    let flags = byte_at(data, 0);
    let ip = if (flags & 1) == 0 {
        IpAddr::V4(Ipv4Addr::new(
            byte_at(data, 1),
            byte_at(data, 2),
            byte_at(data, 3),
            byte_at(data, 4),
        ))
    } else {
        IpAddr::V6(Ipv6Addr::from([
            byte_at(data, 1),
            byte_at(data, 2),
            byte_at(data, 3),
            byte_at(data, 4),
            byte_at(data, 5),
            byte_at(data, 6),
            byte_at(data, 7),
            byte_at(data, 8),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
        ]))
    };

    let text = String::from_utf8_lossy(data.get(1..).unwrap_or(&[]));
    let mut parts = text.split('\0');
    let raw_token = parts.next().unwrap_or("");
    let proof_code = parts.next().filter(|s| !s.is_empty());
    let action = parts.next().filter(|s| !s.is_empty());
    let ua = parts.next().filter(|s| !s.is_empty());
    let ja4 = parts.next().filter(|s| !s.is_empty());
    let path_cand = parts.next().unwrap_or("/api/v2/auth");
    let field_names: Vec<String> = parts.take(6).map(str::to_owned).collect();

    let actor = derive_sink_actor_id(ip, ua, ja4);

    if let Some(decoded) = decode_sink_token(&node_secret, actor, raw_token) {
        match decoded {
            SinkPayload::Stealth(st) => assert!(st.stage <= 3),
            SinkPayload::Tetris(ts) => {
                assert!(ts.score < TETRIS_TARGET_SCORE);
                assert!(ts.cur_piece <= 6);
                assert!(ts.bag_mask <= 0x7F);
                assert!(ts.phase <= 3);
            }
        }
    }

    let mut board = [0u8; 25];
    for (i, slot) in board.iter_mut().enumerate() {
        *slot = byte_at(data, i.saturating_add(5));
    }
    let mut ts = TetrisState {
        board,
        score: u16_le_at(data, 30),
        pieces_placed: u16_le_at(data, 32),
        lines_cleared: u16_le_at(data, 34),
        cur_piece: byte_at(data, 36),
        bag_mask: byte_at(data, 37),
        phase: byte_at(data, 38),
        rng_step: u16_le_at(data, 39),
    };
    let rot = byte_at(data, 41);
    let col = byte_at(data, 42) as i8;
    tetris_apply_move(&mut ts, rot, col, &node_secret, actor);
    assert!(ts.score <= TETRIS_MAX_SCORE);
    assert!(ts.score < TETRIS_TARGET_SCORE);

    let path = normalize_path(path_cand)
        .or_else(|_| normalize_path("/api/v2/auth"))
        .ok();
    let Some(path) = path else {
        return;
    };
    let template = ALL_TEMPLATES[usize::from(flags) % ALL_TEMPLATES.len()];
    let sub = SinkSubmission {
        sync_token: (!raw_token.is_empty()).then_some(raw_token),
        proof_code,
        rot: ((flags & 2) != 0).then_some(rot),
        col: ((flags & 4) != 0).then_some(col),
        action,
        field_names,
        challenge_requested: (flags & 8) != 0,
    };

    for mode in ALL_MODES {
        for accept_json in [true, false] {
            let rendered = evaluate_tarpit_sink(
                mode,
                &node_secret,
                actor,
                &path,
                ALLOWED_ORIGIN,
                template,
                None,
                accept_json,
                &sub,
            );
            if mode == TarpitSinkMode::Off {
                assert!(rendered.is_none());
            } else if let Some(out) = rendered {
                assert!(PassiveOnlySanitizer::sanitize(out.body.as_str(), ALLOWED_ORIGIN).is_ok());
            } else {
                assert!(false);
            }
        }
    }
});
