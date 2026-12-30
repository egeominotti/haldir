mod camouflage;
mod camouflage_scan;
mod commands;
mod commands_prefilter;
mod escape;
mod html_entities;
mod html_entity_names;
#[cfg(kani)]
pub mod kani_proofs;
mod ledger;
mod look;
mod maze;
mod namespaces;
mod sanitizer;
mod shelf;
mod sink_overthink;
mod sink_overthink_puzzle;
mod sink_overthink_render;
mod sink_state;
mod sink_tetris;
mod sink_tetris_pieces;
mod sink_tetris_render;
mod sink_words;
mod templates;
mod types;
mod url_scan;
mod url_tail;
mod urls;
mod wordpress;

pub use camouflage::CamouflageProfile;
pub use maze::{CognitiveTarpit, TarpitResponse};
pub use sanitizer::{PassiveOnlySanitizer, SafeDeceptionPayload, SanitizerViolation};
pub use sink_overthink::{
    OverThinkPuzzle, SinkRender, SinkSubmission, generate_overthink_puzzle, step_stealth_sink,
};
pub use sink_state::{
    SinkActorId, SinkPayload, StealthState, TarpitSinkMode, TetrisState, decode_sink_token,
    derive_sink_actor_id, encode_sink_token,
};
pub use sink_tetris::{TETRIS_MAX_SCORE, TETRIS_TARGET_SCORE, tetris_apply_move};
pub use sink_tetris_render::evaluate_tarpit_sink;
pub use sink_words::SinkWords;
pub use templates::MazeTemplate;
