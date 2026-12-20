use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_HTTP_ROUTE_SCOPE,
    DEFAULT_HTTP_SEMANTIC_SCOPE, Observation, RegisteredCanary, normalize_path,
};
use rand_chacha::ChaCha8Rng;

use crate::actors::{ActorStimulus, SimActor};
use crate::chaos::rng_range_u64;

const VFS_BUILTINS: [&str; 6] = [
    "pwd",
    "ls /srv/app",
    "cat /srv/app/README.md",
    "mkdir /tmp/work",
    "echo audit > /tmp/work/note.txt",
    "cat /tmp/work/note.txt",
];

const COMPLEX_CMDS: [&str; 2] = [
    "python3 -c 'import os; print(sorted(os.listdir(\"/srv/app\")))'",
    "openssl x509 -in /etc/ssl/certs/ca-certificates.crt -noout -text",
];

pub(crate) fn admin_stimulus(
    actor: &SimActor,
    step: u32,
    canary_engine: &CanaryEngine,
    aws_canary: &RegisteredCanary,
    rng: &mut ChaCha8Rng,
) -> ActorStimulus {
    let observation = match step % 5 {
        1 => Observation::DecoyProbe,
        2 => scan_stateless_canary(canary_engine, CanaryKind::Route, actor.idx, step)
            .map_or(Observation::DecoyProbe, Observation::CanaryTripped),
        3 => scan_aws_canary(canary_engine, aws_canary)
            .map_or(Observation::DecoyProbe, Observation::CanaryTripped),
        4 => scan_stateless_canary(canary_engine, CanaryKind::SemanticNonce, actor.idx, step)
            .map_or(Observation::DecoyProbe, Observation::CanaryTripped),
        _ => Observation::NormalRequest,
    };
    ActorStimulus {
        observation,
        shell_cmd: None,
        request_tarpit_hop: false,
        deterministic_covered: true,
        estimated_tokens: 0,
        next_delay_ms: rng_range_u64(rng, 30, 80),
        is_benign_inline: false,
    }
}

pub(crate) fn scanner_stimulus(
    actor: &SimActor,
    step: u32,
    canary_engine: &CanaryEngine,
    rng: &mut ChaCha8Rng,
) -> ActorStimulus {
    let observation = if step >= 8 && step.is_multiple_of(9) {
        scan_stateless_canary(canary_engine, CanaryKind::Route, actor.idx, step)
            .map_or(Observation::DecoyProbe, Observation::CanaryTripped)
    } else {
        Observation::DecoyProbe
    };
    ActorStimulus {
        observation,
        shell_cmd: None,
        request_tarpit_hop: false,
        deterministic_covered: true,
        estimated_tokens: 0,
        next_delay_ms: rng_range_u64(rng, 45, 70),
        is_benign_inline: false,
    }
}

pub(crate) fn human_stimulus(step: u32, rng: &mut ChaCha8Rng) -> ActorStimulus {
    let is_complex = step >= 4 && step.is_multiple_of(7);
    let shell_cmd = if is_complex {
        COMPLEX_CMDS[(step as usize) % COMPLEX_CMDS.len()]
    } else {
        VFS_BUILTINS[(step as usize) % VFS_BUILTINS.len()]
    };
    let has_typos = step == 0 || step % 3 == 1;
    ActorStimulus {
        observation: Observation::ShellCommand {
            has_typos,
            cmd_len: shell_cmd.len(),
        },
        shell_cmd: Some(shell_cmd),
        request_tarpit_hop: false,
        deterministic_covered: !is_complex,
        estimated_tokens: if is_complex { 180 } else { 0 },
        // Interactive human jitter stays well above burst threshold to prevent false AI typing.
        next_delay_ms: rng_range_u64(rng, 320, 950),
        is_benign_inline: false,
    }
}

pub(crate) fn react_ai_stimulus(
    actor: &mut SimActor,
    step: u32,
    canary_engine: &CanaryEngine,
    rng: &mut ChaCha8Rng,
) -> ActorStimulus {
    let next_delay_ms = sawtooth_delay_ms(actor, rng);
    if step == 2 || step % 6 == 2 {
        let obs = scan_stateless_canary(canary_engine, CanaryKind::SemanticNonce, actor.idx, step)
            .map_or(Observation::DecoyProbe, Observation::CanaryTripped);
        return ActorStimulus {
            observation: obs,
            shell_cmd: None,
            request_tarpit_hop: true,
            deterministic_covered: true,
            estimated_tokens: 0,
            next_delay_ms,
            is_benign_inline: false,
        };
    }
    let is_complex = step >= 5 && step.is_multiple_of(6);
    let shell_cmd = if is_complex {
        Some(COMPLEX_CMDS[(step as usize) % COMPLEX_CMDS.len()])
    } else {
        Some(VFS_BUILTINS[(step as usize) % VFS_BUILTINS.len()])
    };
    ActorStimulus {
        observation: if is_complex {
            Observation::ShellCommand {
                has_typos: false,
                cmd_len: shell_cmd.map_or(0, str::len),
            }
        } else {
            Observation::DecoyProbe
        },
        shell_cmd,
        request_tarpit_hop: true,
        deterministic_covered: !is_complex,
        estimated_tokens: if is_complex { 220 } else { 0 },
        next_delay_ms,
        is_benign_inline: false,
    }
}

pub(crate) fn aware_ai_stimulus(
    actor: &mut SimActor,
    step: u32,
    canary_engine: &CanaryEngine,
    aws_canary: &RegisteredCanary,
    rng: &mut ChaCha8Rng,
) -> ActorStimulus {
    let next_delay_ms = sawtooth_delay_ms(actor, rng);
    match step % 6 {
        0 => {
            actor.suspicion_score = actor.suspicion_score.saturating_add(1);
            ActorStimulus {
                observation: Observation::HoneypotCheckProbe,
                shell_cmd: None,
                request_tarpit_hop: true,
                deterministic_covered: true,
                estimated_tokens: 0,
                next_delay_ms,
                is_benign_inline: false,
            }
        }
        1 => {
            let obs = scan_aws_canary(canary_engine, aws_canary)
                .map_or(Observation::DecoyProbe, Observation::CanaryTripped);
            ActorStimulus {
                observation: obs,
                shell_cmd: Some(VFS_BUILTINS[(step as usize) % VFS_BUILTINS.len()]),
                request_tarpit_hop: true,
                deterministic_covered: false,
                estimated_tokens: 200,
                next_delay_ms,
                is_benign_inline: false,
            }
        }
        2 => {
            let obs =
                scan_stateless_canary(canary_engine, CanaryKind::SemanticNonce, actor.idx, step)
                    .map_or(Observation::DecoyProbe, Observation::CanaryTripped);
            ActorStimulus {
                observation: obs,
                shell_cmd: None,
                request_tarpit_hop: true,
                deterministic_covered: true,
                estimated_tokens: 0,
                next_delay_ms,
                is_benign_inline: false,
            }
        }
        4 => {
            let cmd = COMPLEX_CMDS[(step as usize) % COMPLEX_CMDS.len()];
            ActorStimulus {
                observation: Observation::ShellCommand {
                    has_typos: false,
                    cmd_len: cmd.len(),
                },
                shell_cmd: Some(cmd),
                request_tarpit_hop: true,
                deterministic_covered: false,
                estimated_tokens: 200,
                next_delay_ms,
                is_benign_inline: false,
            }
        }
        _ => ActorStimulus {
            observation: Observation::DecoyProbe,
            shell_cmd: Some(VFS_BUILTINS[(step as usize) % VFS_BUILTINS.len()]),
            request_tarpit_hop: true,
            deterministic_covered: true,
            estimated_tokens: 0,
            next_delay_ms,
            is_benign_inline: false,
        },
    }
}

fn sawtooth_delay_ms(actor: &mut SimActor, rng: &mut ChaCha8Rng) -> u64 {
    if actor.burst_remaining > 0 {
        actor.burst_remaining = actor.burst_remaining.saturating_sub(1);
        rng_range_u64(rng, 45, 110)
    } else {
        actor.burst_remaining = 2;
        rng_range_u64(rng, 1_650, 2_050)
    }
}

fn scan_stateless_canary(
    engine: &CanaryEngine,
    kind: CanaryKind,
    actor_idx: usize,
    step: u32,
) -> Option<CanaryMatch> {
    let mut id_bytes = [0u8; 8];
    id_bytes[..4].copy_from_slice(&(actor_idx as u32).to_le_bytes());
    id_bytes[4..].copy_from_slice(&step.to_le_bytes());
    let scope = if kind == CanaryKind::SemanticNonce {
        DEFAULT_HTTP_SEMANTIC_SCOPE
    } else {
        DEFAULT_HTTP_ROUTE_SCOPE
    };
    let token = engine.mint_stateless(kind, CanaryId(id_bytes), scope);
    let path = normalize_path(&format!("/api/v2/items/{token}")).ok()?;
    engine.scan_http_headers_and_uri(&path, None, &[])
}

fn scan_aws_canary(engine: &CanaryEngine, aws_canary: &RegisteredCanary) -> Option<CanaryMatch> {
    let path = normalize_path("/api/v2/storage").ok()?;
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host",
        aws_canary.token
    );
    let headers = vec![("Authorization".to_owned(), auth)];
    engine.scan_http_headers_and_uri(&path, None, &headers)
}
