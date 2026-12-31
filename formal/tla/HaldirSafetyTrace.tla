-------------------------- MODULE HaldirSafetyTrace --------------------------
(*
 * TLA+ trace validation (refinement checking) proving that concrete execution
 * traces exported from the real Rust implementation (haldir-core::classifier,
 * PassiveOnlySanitizer, and haldir-enforce BanTable/XDP planning) satisfy
 * HaldirSafety.tla without weakening any specification invariant or property.
 *)
EXTENDS Naturals, Sequences, FiniteSets, HaldirRustTrace

CONSTANTS
    Actors,
    Allowlist,
    BenignActors,
    AiActors,
    WorkloadActors,
    ScannerActors,
    HumanActors,
    Modes,
    MaxTtl,
    PassivePayloadSet,
    ActivePayloadSet

VARIABLES
    trace_id,
    idx,
    mode,
    shadow,
    blocked_ai_sink,
    containment,
    epoch_ttl,
    tripped_canary,
    outbox,
    xdp_blocklist,
    xdp_cidr_blocklist,
    last_outcome,
    emitted_payloads,
    l3_dropped

safety_vars ==
    <<mode, shadow, blocked_ai_sink, containment, epoch_ttl, tripped_canary,
      outbox, xdp_blocklist, xdp_cidr_blocklist, last_outcome, emitted_payloads, l3_dropped>>

trace_vars == <<trace_id, idx, safety_vars>>

Safety == INSTANCE HaldirSafety WITH
    Actors <- Actors,
    Allowlist <- Allowlist,
    BenignActors <- BenignActors,
    AiActors <- AiActors,
    WorkloadActors <- WorkloadActors,
    ScannerActors <- ScannerActors,
    HumanActors <- HumanActors,
    Modes <- Modes,
    MaxTtl <- MaxTtl,
    PassivePayloadSet <- PassivePayloadSet,
    ActivePayloadSet <- ActivePayloadSet,
    mode <- mode,
    shadow <- shadow,
    blocked_ai_sink <- blocked_ai_sink,
    containment <- containment,
    epoch_ttl <- epoch_ttl,
    tripped_canary <- tripped_canary,
    outbox <- outbox,
    xdp_blocklist <- xdp_blocklist,
    xdp_cidr_blocklist <- xdp_cidr_blocklist,
    last_outcome <- last_outcome,
    emitted_payloads <- emitted_payloads,
    l3_dropped <- l3_dropped

ASSUME Len(RustTraces) >= 1
ASSUME \A t \in 1..Len(RustTraces) : Len(RustTraces[t]) >= 1

BindState(s) ==
    /\ mode = s.mode
    /\ shadow = s.shadow
    /\ blocked_ai_sink = s.blocked_ai_sink
    /\ containment = s.containment
    /\ epoch_ttl = s.epoch_ttl
    /\ tripped_canary = s.tripped_canary
    /\ outbox = s.outbox
    /\ xdp_blocklist = s.xdp_blocklist
    /\ xdp_cidr_blocklist = s.xdp_cidr_blocklist
    /\ last_outcome = s.last_outcome
    /\ emitted_payloads = s.emitted_payloads
    /\ l3_dropped = s.l3_dropped

BindNextState(s) ==
    /\ mode' = s.mode
    /\ shadow' = s.shadow
    /\ blocked_ai_sink' = s.blocked_ai_sink
    /\ containment' = s.containment
    /\ epoch_ttl' = s.epoch_ttl
    /\ tripped_canary' = s.tripped_canary
    /\ outbox' = s.outbox
    /\ xdp_blocklist' = s.xdp_blocklist
    /\ xdp_cidr_blocklist' = s.xdp_cidr_blocklist
    /\ last_outcome' = s.last_outcome
    /\ emitted_payloads' = s.emitted_payloads
    /\ l3_dropped' = s.l3_dropped

Init ==
    /\ trace_id \in 1..Len(RustTraces)
    /\ idx = 1
    /\ BindState(RustTraces[trace_id][1])

Step ==
    /\ idx < Len(RustTraces[trace_id])
    /\ idx' = idx + 1
    /\ UNCHANGED trace_id
    /\ BindNextState(RustTraces[trace_id][idx + 1])

Done ==
    /\ idx = Len(RustTraces[trace_id])
    /\ UNCHANGED trace_vars

Next == Step \/ Done

Spec == Init /\ [][Next]_trace_vars /\ WF_trace_vars(Step)

(* Every exported Rust trace must start in a valid HaldirSafety!Init state. *)
InvInitRefines ==
    idx = 1 => Safety!Init

InvTypeOK == Safety!TypeOK
InvZeroFalsePositiveBenign == Safety!InvZeroFalsePositiveBenign
InvAllowlistProtected == Safety!InvAllowlistProtected
InvXdpAllowlistPrecedence == Safety!InvXdpAllowlistPrecedence
InvTarpitReachable == Safety!InvTarpitReachable
InvFailOpenInline == Safety!InvFailOpenInline
InvCanaryRevocationMonotonic == Safety!InvCanaryRevocationMonotonic
InvPassiveOnlyAlphabet == Safety!InvPassiveOnlyAlphabet
InvSentinelNeverBlocksDirectly == Safety!InvSentinelNeverBlocksDirectly
InvDetectPolicyNeverIsolates == Safety!InvDetectPolicyNeverIsolates

(* True transition refinement: every step satisfies Safety!Next \/ UNCHANGED. *)
PropRefines == [][Safety!Next \/ UNCHANGED safety_vars]_safety_vars
PropEpochMonotonic == Safety!PropEpochMonotonic
PropNothingOutlivesItsBan == Safety!PropNothingOutlivesItsBan
PropTraceCompletes == <>(idx = Len(RustTraces[trace_id]))

=============================================================================
