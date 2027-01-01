#![no_main]

use haldir_sentinel_proto::behavior_kv::{
    BehaviorSessionTracker, encode_behavior_kv_line, parse_behavior_kv_line,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(rec) = parse_behavior_kv_line(text) {
            let encoded = encode_behavior_kv_line(&rec);
            let reparsed = parse_behavior_kv_line(&encoded)
                .expect("encoded behavior kv record must always re-parse");
            assert_eq!(rec, reparsed);
            let _ = rec.to_sentinel_event_frame();
            let mut tracker = BehaviorSessionTracker::with_capacity(8);
            let (seq, dt, prev) = tracker.advance(rec.sid, rec.ts_ms, rec.reaction);
            assert_eq!(seq, 1);
            assert_eq!(dt, 0);
            assert_eq!(prev, None);
        }
    }
});
