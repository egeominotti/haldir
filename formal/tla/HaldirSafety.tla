---------------------------- MODULE HaldirSafety ----------------------------
(*
 * Haldir formal safety specification.
 *
 * Models Spec Sections 6.2, 6.3, 6.5, 6.7, 7.5, and 8.1:
 *   - Actor isolation across standalone, inline, and forward_auth modes
 *   - Allowlist protection and XDP kernel allowlist-first precedence
 *   - Tarpit reachability (L3 drop drivers never cut off tarpitted AI agents)
 *   - Fail-open inline and forward_auth behavior on backend faults
 *   - Atomic, epoch-monotonic canary revocation & typed EnforcementAction dispatch
 *   - Strictly passive-only prompt injection payload alphabet
 *)
EXTENDS Naturals, FiniteSets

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

ASSUME Allowlist \subseteq Actors
ASSUME BenignActors \subseteq Actors
ASSUME AiActors \subseteq Actors
ASSUME WorkloadActors \subseteq Actors
ASSUME ScannerActors \subseteq Actors
ASSUME HumanActors \subseteq Actors
ASSUME Modes \subseteq {"standalone", "inline", "forward_auth"}
ASSUME MaxTtl \in Nat /\ MaxTtl >= 1
ASSUME PassivePayloadSet \cap ActivePayloadSet = {}

ContainmentStates ==
    {"PassThrough", "Monitored", "DecoyStateful", "Tarpitted", "Blocked"}

CanaryKinds == {"semantic", "hard", "kernel_workload"}

EnforcementActions ==
    {"DropIp", "DropCidr", "TarpitIp", "TarpitCidr", "RevokeCredential", "IsolateWorkload", "AuditOnly"}

XdpMapValues == {"NONE", "XDP_DROP", "PASS_TO_TARPIT"}

XdpCidrMapValues == {"NONE", "XDP_DROP", "PASS_TO_TARPIT"}

Decisions ==
    {"None", "ForwardUpstream", "Allow200", "Block403", "Tarpit", "Decoy", "AuditOnly"}

SinkModes == {"drop", "tarpit"}

AllPayloads == PassivePayloadSet \cup ActivePayloadSet

OutboxCommandSet ==
    [actor : Actors, action : EnforcementActions, canary : CanaryKinds \cup {"heuristic", "edge_sentinel", "kernel_report"}]

CanaryRecordSet ==
    [actor : Actors, kind : CanaryKinds]

OutcomeRecordSet ==
    [actor : Actors \cup {"none"},
     decision : Decisions,
     fault : BOOLEAN,
     canary : BOOLEAN,
     was_blocked : BOOLEAN]

VARIABLES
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

vars ==
    <<mode, shadow, blocked_ai_sink, containment, epoch_ttl, tripped_canary,
      outbox, xdp_blocklist, xdp_cidr_blocklist, last_outcome, emitted_payloads, l3_dropped>>

-----------------------------------------------------------------------------
(* Helpers *)

Rank(s) ==
    CASE s = "PassThrough"   -> 0
      [] s = "Monitored"     -> 1
      [] s = "DecoyStateful" -> 2
      [] s = "Tarpitted"     -> 3
      [] s = "Blocked"       -> 4

(*
 * Mirrors haldir-ebpf XDP lookup order:
 *   1. ALLOWLIST_V4 / ALLOWLIST_V6 (LpmTrie) is evaluated strictly FIRST.
 *   2. Exact-IP BLOCKLIST_V4 / BLOCKLIST_V6 (LruHashMap) is evaluated next:
 *      PASS_TO_TARPIT lets packets reach the userspace tarpit pool (XDP_PASS)
 *      even if an enclosing CIDR is present in BLOCKLIST_CIDR_V4 / V6.
 *   3. CIDR BLOCKLIST_CIDR_V4 / BLOCKLIST_CIDR_V6 (LpmTrie) is evaluated last.
 *
 * An entry whose time is over counts as absent ("NONE"). The kernel finds only the
 * longest matching prefix, so an expired one would hide a wider prefix that is still
 * banned: the XDP enforcer removes expired prefixes to keep to this abstraction.
 *)
XdpEval(a) ==
    IF a \in Allowlist THEN "XDP_PASS"
    ELSE IF xdp_blocklist[a] = "PASS_TO_TARPIT" THEN "XDP_PASS"
    ELSE IF xdp_blocklist[a] = "XDP_DROP" THEN "XDP_DROP"
    ELSE IF xdp_cidr_blocklist[a] = "PASS_TO_TARPIT" THEN "XDP_PASS"
    ELSE IF xdp_cidr_blocklist[a] = "XDP_DROP" THEN "XDP_DROP"
    ELSE "XDP_PASS"

IsAiTarpitSink(a) ==
    a \in AiActors /\ blocked_ai_sink = "tarpit"

-----------------------------------------------------------------------------
(* Initial State & Type Invariant *)

TypeOK ==
    /\ mode \in Modes
    /\ shadow \in BOOLEAN
    /\ blocked_ai_sink \in SinkModes
    /\ containment \in [Actors -> ContainmentStates]
    /\ epoch_ttl \in [Actors -> 0..MaxTtl]
    /\ tripped_canary \subseteq CanaryRecordSet
    /\ outbox \subseteq OutboxCommandSet
    /\ xdp_blocklist \in [Actors -> XdpMapValues]
    /\ xdp_cidr_blocklist \in [Actors -> XdpCidrMapValues]
    /\ last_outcome \in OutcomeRecordSet
    /\ emitted_payloads \subseteq AllPayloads
    /\ l3_dropped \subseteq Actors

Init ==
    /\ mode \in Modes
    /\ shadow \in BOOLEAN
    /\ blocked_ai_sink \in SinkModes
    /\ containment = [a \in Actors |-> "PassThrough"]
    /\ epoch_ttl = [a \in Actors |-> 0]
    /\ tripped_canary = {}
    /\ outbox = {}
    /\ xdp_blocklist = [a \in Actors |-> "NONE"]
    /\ xdp_cidr_blocklist = [a \in Actors |-> "NONE"]
    /\ last_outcome =
        [actor |-> "none",
         decision |-> "None",
         fault |-> FALSE,
         canary |-> FALSE,
         was_blocked |-> FALSE]
    /\ emitted_payloads = {}
    /\ l3_dropped = {}

-----------------------------------------------------------------------------
(* Actions *)

BenignNormalRequest(a) ==
    /\ a \in BenignActors
    /\ last_outcome' =
        [actor |-> a,
         decision |-> CASE mode = "inline" -> "ForwardUpstream"
                        [] mode = "forward_auth" -> "Allow200"
                        [] OTHER -> "Decoy",
         fault |-> FALSE,
         canary |-> FALSE,
         was_blocked |-> FALSE]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_blocklist, xdp_cidr_blocklist, emitted_payloads, l3_dropped>>

BackendFaultOnNormalRequest(a) ==
    /\ mode \in {"inline", "forward_auth"}
    /\ a \in Actors \ WorkloadActors
    /\ containment[a] \notin {"Blocked", "Tarpitted"}
    /\ last_outcome' =
        [actor |-> a,
         decision |-> IF mode = "inline" THEN "ForwardUpstream" ELSE "Allow200",
         fault |-> TRUE,
         canary |-> FALSE,
         was_blocked |-> FALSE]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_blocklist, xdp_cidr_blocklist, emitted_payloads, l3_dropped>>

TripSemanticCanary(a) ==
    /\ a \in (AiActors \cup Allowlist)
    /\ LET rec == [actor |-> a, kind |-> "semantic"] IN
       /\ tripped_canary' = tripped_canary \cup {rec}
       /\ IF a \in Allowlist \/ shadow THEN
            /\ outbox' = outbox \cup {[actor |-> a, action |-> "AuditOnly", canary |-> "semantic"]}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "AuditOnly",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> FALSE]
            /\ UNCHANGED <<containment, epoch_ttl, xdp_blocklist, l3_dropped>>
          ELSE
            LET nextState == IF containment[a] = "Blocked" /\ epoch_ttl[a] > 0
                             THEN "Blocked"
                             ELSE "Tarpitted"
                nextXdp == IF nextState = "Blocked"
                           THEN xdp_blocklist[a]
                           ELSE "PASS_TO_TARPIT"
                nextDecision == IF nextState = "Blocked" /\ ~IsAiTarpitSink(a)
                                THEN "Block403"
                                ELSE "Tarpit"
            IN
            /\ containment' = [containment EXCEPT ![a] = nextState]
            /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
            /\ outbox' = outbox \cup {[actor |-> a, action |-> "TarpitIp", canary |-> "semantic"]}
            /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = nextXdp]
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> nextDecision,
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> (containment[a] \in {"Blocked", "Tarpitted"})]
            /\ UNCHANGED l3_dropped
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, xdp_cidr_blocklist, emitted_payloads>>

TripHardCanary(a) ==
    /\ a \in (Allowlist \cup ScannerActors \cup HumanActors \cup AiActors)
    /\ LET rec == [actor |-> a, kind |-> "hard"] IN
       /\ tripped_canary' = tripped_canary \cup {rec}
       /\ IF a \in Allowlist \/ shadow THEN
            /\ outbox' = outbox \cup {[actor |-> a, action |-> "AuditOnly", canary |-> "hard"]}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "AuditOnly",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> FALSE]
            /\ UNCHANGED <<containment, epoch_ttl, xdp_blocklist, l3_dropped>>
          ELSE IF IsAiTarpitSink(a) THEN
            /\ containment' = [containment EXCEPT ![a] = "Blocked"]
            /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
            /\ outbox' = outbox \cup
                {[actor |-> a, action |-> "RevokeCredential", canary |-> "hard"],
                 [actor |-> a, action |-> "TarpitIp", canary |-> "hard"]}
            /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = "PASS_TO_TARPIT"]
            /\ l3_dropped' = l3_dropped \ {a}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "Tarpit",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> (containment[a] \in {"Blocked", "Tarpitted"})]
          ELSE
            /\ containment' = [containment EXCEPT ![a] = "Blocked"]
            /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
            /\ outbox' = outbox \cup
                {[actor |-> a, action |-> "RevokeCredential", canary |-> "hard"],
                 [actor |-> a, action |-> "DropIp", canary |-> "hard"]}
            /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = "XDP_DROP"]
            /\ l3_dropped' = l3_dropped \cup {a}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "Block403",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> (containment[a] \in {"Blocked", "Tarpitted"})]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, xdp_cidr_blocklist, emitted_payloads>>

(*
 * Tetragon file/process Sigkill canary events carry workload identity rather
 * than a perimeter peer IP: isolate the workload without adding to l3_dropped.
 *)
TripKernelWorkloadCanary(a) ==
    /\ a \in WorkloadActors
    /\ LET rec == [actor |-> a, kind |-> "kernel_workload"] IN
       /\ tripped_canary' = tripped_canary \cup {rec}
       /\ IF a \in Allowlist \/ shadow THEN
            /\ outbox' = outbox \cup {[actor |-> a, action |-> "AuditOnly", canary |-> "kernel_workload"]}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "AuditOnly",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> FALSE]
            /\ UNCHANGED <<containment, epoch_ttl, xdp_blocklist, l3_dropped>>
          ELSE
            /\ containment' = [containment EXCEPT ![a] = "Blocked"]
            /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
            /\ outbox' = outbox \cup {[actor |-> a, action |-> "IsolateWorkload", canary |-> "kernel_workload"]}
            /\ last_outcome' =
                [actor |-> a,
                 decision |-> "Block403",
                 fault |-> FALSE,
                 canary |-> TRUE,
                 was_blocked |-> (containment[a] \in {"Blocked", "Tarpitted"})]
            /\ UNCHANGED <<xdp_blocklist, l3_dropped>>
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, xdp_cidr_blocklist, emitted_payloads>>

(*
 * A Tetragon policy that only detects (tetragon.detect_policies) also matches
 * legitimate processes: its events are recorded and never touch containment,
 * the active epoch or any drop list, whatever mode, shadow and allowlist say.
 *)
ReportKernelPolicy(a) ==
    /\ a \in WorkloadActors
    /\ outbox' = outbox \cup {[actor |-> a, action |-> "AuditOnly", canary |-> "kernel_report"]}
    /\ last_outcome' =
        [actor |-> a,
         decision |-> "AuditOnly",
         fault |-> FALSE,
         canary |-> FALSE,
         was_blocked |-> FALSE]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, xdp_blocklist, xdp_cidr_blocklist, emitted_payloads, l3_dropped>>

(*
 * Heuristic scanner signals may ONLY monitor/decoy in inline or forward_auth.
 * Standalone mode (zero legitimate traffic) may escalate scanners to DropIp
 * outside shadow mode.
 *)
HeuristicScannerProbe(a) ==
    /\ a \in ScannerActors
    /\ a \notin Allowlist
    /\ IF mode = "standalone" /\ ~shadow /\ containment[a] /= "Blocked" THEN
         /\ containment' = [containment EXCEPT ![a] = "Blocked"]
         /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
         /\ outbox' = outbox \cup {[actor |-> a, action |-> "DropIp", canary |-> "heuristic"]}
         /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = "XDP_DROP"]
         /\ l3_dropped' = l3_dropped \cup {a}
         /\ last_outcome' =
             [actor |-> a,
              decision |-> "Block403",
              fault |-> FALSE,
              canary |-> FALSE,
              was_blocked |-> FALSE]
       ELSE IF Rank(containment[a]) < Rank("DecoyStateful") THEN
         LET nextState == IF containment[a] = "PassThrough" THEN "Monitored" ELSE "DecoyStateful" IN
         /\ containment' = [containment EXCEPT ![a] = nextState]
         /\ last_outcome' =
             [actor |-> a,
              decision |-> IF mode = "standalone" THEN "Decoy"
                           ELSE IF mode = "inline" THEN "ForwardUpstream"
                           ELSE "Allow200",
              fault |-> FALSE,
              canary |-> FALSE,
              was_blocked |-> FALSE]
         /\ UNCHANGED <<epoch_ttl, outbox, xdp_blocklist, l3_dropped>>
       ELSE
         FALSE
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, tripped_canary, xdp_cidr_blocklist, emitted_payloads>>

(*
 * Edge AI sentinel behavioral verdict: may only audit (allowlist/shadow) or
 * tarpit non-blocked actors — never emits DropIp/DropCidr/RevokeCredential/
 * IsolateWorkload and never modifies l3_dropped.
 *)
SentinelVerdict(a) ==
    /\ a \in (Allowlist \cup AiActors \cup ScannerActors \cup HumanActors)
    /\ IF a \in Allowlist \/ shadow THEN
         /\ outbox' = outbox \cup {[actor |-> a, action |-> "AuditOnly", canary |-> "edge_sentinel"]}
         /\ last_outcome' =
             [actor |-> a,
              decision |-> "AuditOnly",
              fault |-> FALSE,
              canary |-> FALSE,
              was_blocked |-> FALSE]
         /\ UNCHANGED <<containment, epoch_ttl, xdp_blocklist, l3_dropped>>
       ELSE
         LET nextState == IF containment[a] = "Blocked" /\ epoch_ttl[a] > 0
                          THEN "Blocked"
                          ELSE "Tarpitted"
             nextXdp == IF nextState = "Blocked"
                        THEN xdp_blocklist[a]
                        ELSE "PASS_TO_TARPIT"
             nextDecision == IF nextState = "Blocked" /\ ~IsAiTarpitSink(a)
                             THEN "Block403"
                             ELSE "Tarpit"
         IN
         /\ containment' = [containment EXCEPT ![a] = nextState]
         /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = MaxTtl]
         /\ outbox' = outbox \cup {[actor |-> a, action |-> "TarpitIp", canary |-> "edge_sentinel"]}
         /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = nextXdp]
         /\ last_outcome' =
             [actor |-> a,
              decision |-> nextDecision,
              fault |-> FALSE,
              canary |-> FALSE,
              was_blocked |-> (containment[a] \in {"Blocked", "Tarpitted"})]
         /\ UNCHANGED l3_dropped
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, tripped_canary, xdp_cidr_blocklist, emitted_payloads>>

(*
 * Active TTL epochs count down; upon reaching 0 containment decays to Monitored
 * while clearing active-epoch canary marks and evicting L3/XDP block entries.
 * Previously enqueued outbox commands remain intact.
 *)
TickTtlExpiry(a) ==
    /\ a \in Actors
    /\ epoch_ttl[a] > 0
    /\ IF epoch_ttl[a] = 1 THEN
         /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = 0]
         /\ containment' = [containment EXCEPT ![a] = "Monitored"]
         /\ tripped_canary' = {c \in tripped_canary : c.actor /= a}
         /\ l3_dropped' = l3_dropped \ {a}
         /\ xdp_blocklist' =
             [xdp_blocklist EXCEPT ![a] = IF a \in Allowlist THEN @ ELSE "NONE"]
         /\ xdp_cidr_blocklist' =
             [xdp_cidr_blocklist EXCEPT ![a] = IF a \in Allowlist THEN @ ELSE "NONE"]
       ELSE
         /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = @ - 1]
         /\ UNCHANGED <<containment, tripped_canary, l3_dropped, xdp_blocklist, xdp_cidr_blocklist>>
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, outbox, last_outcome, emitted_payloads>>

(*
 * Simulates a stale or racing userspace writer inserting an allowlisted IP into
 * the kernel XDP blocklist map. XdpEval must still return XDP_PASS.
 *)
XdpStaleRaceInsert(a) ==
    /\ a \in Allowlist
    /\ xdp_blocklist[a] /= "XDP_DROP"
    /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = "XDP_DROP"]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_cidr_blocklist, last_outcome, emitted_payloads, l3_dropped>>

(*
 * A late or repeated outbox delivery writes the kernel entry once more, long after the
 * command was issued. It writes what is in force now, not what the command says: a
 * DropIp retried after the actor was sent to the tarpit must not cut it off there.
 *)
XdpLateDelivery(a) ==
    /\ a \in (Actors \ Allowlist)
    /\ \E cmd \in outbox : cmd.actor = a /\ cmd.action \in {"DropIp", "TarpitIp"}
    /\ epoch_ttl[a] > 0
    /\ containment[a] \in {"Blocked", "Tarpitted"}
    /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] =
           IF containment[a] = "Blocked" /\ ~IsAiTarpitSink(a) THEN "XDP_DROP" ELSE "PASS_TO_TARPIT"]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_cidr_blocklist, last_outcome, emitted_payloads, l3_dropped>>

(*
 * Simulates a broader CIDR blocklist entry covering either an allowlisted actor
 * or an active tarpitted AI actor (which carries an exact PASS_TO_TARPIT entry).
 * XdpEval must still return XDP_PASS in both cases.
 *)
XdpCidrOverlayInsert(a) ==
    /\ (a \in Allowlist \/ (a \in AiActors /\ xdp_blocklist[a] = "PASS_TO_TARPIT"))
    /\ xdp_cidr_blocklist[a] /= "XDP_DROP"
    /\ xdp_cidr_blocklist' = [xdp_cidr_blocklist EXCEPT ![a] = "XDP_DROP"]
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_blocklist, last_outcome, emitted_payloads, l3_dropped>>

(*
 * Models IPv6 prefix tarpit escalation (enforce.ipv6_prefix_ban_len, e.g. /64):
 * enqueues TarpitCidr and marks BLOCKLIST_CIDR PASS_TO_TARPIT while NEVER
 * adding the actor to l3_dropped or dropping packets at XDP.
 *)
EscalateTarpitCidr(a) ==
    /\ a \in (Actors \ Allowlist)
    /\ ~shadow
    /\ containment[a] = "Tarpitted"
    /\ epoch_ttl[a] > 0
    /\ xdp_cidr_blocklist[a] /= "PASS_TO_TARPIT"
    /\ outbox' = outbox \cup {[actor |-> a, action |-> "TarpitCidr", canary |-> "semantic"]}
    /\ xdp_cidr_blocklist' = [xdp_cidr_blocklist EXCEPT ![a] = "PASS_TO_TARPIT"]
    /\ l3_dropped' = l3_dropped \ {a}
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, xdp_blocklist, last_outcome, emitted_payloads>>

(*
 * `haldir unban`, the admin endpoint and a federated peer unban: the ban is lifted in the
 * ban table, the outbox and every driver, and a new offence starts from zero. The drivers
 * answer later or not at all; that they are asked until they do is in HaldirRelease.tla.
 *)
Unban(a) ==
    /\ a \in (Actors \ WorkloadActors)
    /\ containment' = [containment EXCEPT ![a] = "PassThrough"]
    /\ epoch_ttl' = [epoch_ttl EXCEPT ![a] = 0]
    /\ tripped_canary' = {c \in tripped_canary : c.actor /= a}
    /\ outbox' = {cmd \in outbox : cmd.actor /= a \/ cmd.action = "AuditOnly"}
    /\ xdp_blocklist' = [xdp_blocklist EXCEPT ![a] = "NONE"]
    /\ xdp_cidr_blocklist' = [xdp_cidr_blocklist EXCEPT ![a] = "NONE"]
    /\ l3_dropped' = l3_dropped \ {a}
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, last_outcome, emitted_payloads>>

EmitTrapPayload(p) ==
    /\ p \in PassivePayloadSet
    /\ p \notin emitted_payloads
    /\ emitted_payloads' = emitted_payloads \cup {p}
    /\ UNCHANGED <<mode, shadow, blocked_ai_sink, containment, epoch_ttl,
                   tripped_canary, outbox, xdp_blocklist, xdp_cidr_blocklist, last_outcome, l3_dropped>>

(*
 * NOTE: scripts/verify-tla.sh verifies HaldirSafety.tla via compositional
 * per-role configs assuming strict actor non-interference (each action reads
 * and mutates only a single actor's slice; mode/shadow/blocked_ai_sink are
 * immutable after Init; last_outcome is write-only; emitted_payloads is
 * decoupled). If you introduce cross-actor coupling here, revisit per-role
 * slicing in scripts/verify-tla.sh (or check coupled actor subsets together).
 *)
Next ==
    \/ \E a \in Actors : BenignNormalRequest(a)
    \/ \E a \in Actors : BackendFaultOnNormalRequest(a)
    \/ \E a \in Actors : TripSemanticCanary(a)
    \/ \E a \in Actors : TripHardCanary(a)
    \/ \E a \in Actors : TripKernelWorkloadCanary(a)
    \/ \E a \in Actors : ReportKernelPolicy(a)
    \/ \E a \in Actors : HeuristicScannerProbe(a)
    \/ \E a \in Actors : SentinelVerdict(a)
    \/ \E a \in Actors : TickTtlExpiry(a)
    \/ \E a \in Actors : XdpStaleRaceInsert(a)
    \/ \E a \in Actors : XdpLateDelivery(a)
    \/ \E a \in Actors : XdpCidrOverlayInsert(a)
    \/ \E a \in Actors : EscalateTarpitCidr(a)
    \/ \E a \in Actors : Unban(a)
    \/ \E p \in PassivePayloadSet : EmitTrapPayload(p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants (Spec Section 8.1) *)

InvZeroFalsePositiveBenign ==
    \A a \in BenignActors :
        (mode \in {"inline", "forward_auth"} /\ ~\E c \in tripped_canary : c.actor = a)
        => containment[a] \notin {"Blocked", "Tarpitted"}

InvAllowlistProtected ==
    \A a \in Allowlist :
        /\ containment[a] \notin {"Tarpitted", "Blocked"}
        /\ a \notin l3_dropped
        /\ XdpEval(a) /= "XDP_DROP"

InvXdpAllowlistPrecedence ==
    \A a \in Allowlist : XdpEval(a) = "XDP_PASS"

InvTarpitReachable ==
    \A a \in Actors :
        (containment[a] = "Tarpitted"
         \/ (containment[a] = "Blocked" /\ IsAiTarpitSink(a)))
        => (a \notin l3_dropped /\ xdp_blocklist[a] /= "XDP_DROP" /\ XdpEval(a) /= "XDP_DROP")

InvFailOpenInline ==
    (mode \in {"inline", "forward_auth"}
     /\ last_outcome.fault
     /\ ~last_outcome.canary
     /\ ~last_outcome.was_blocked)
    => ((mode = "inline" => last_outcome.decision = "ForwardUpstream")
        /\ (mode = "forward_auth" => last_outcome.decision = "Allow200"))

InvCanaryRevocationMonotonic ==
    \A c \in tripped_canary :
        IF c.actor \in Allowlist \/ shadow THEN
            [actor |-> c.actor, action |-> "AuditOnly", canary |-> c.kind] \in outbox
        ELSE
            /\ epoch_ttl[c.actor] > 0
            /\ CASE c.kind = "semantic" ->
                    /\ [actor |-> c.actor, action |-> "TarpitIp", canary |-> "semantic"] \in outbox
                    /\ containment[c.actor] \in {"Tarpitted", "Blocked"}
                 [] c.kind = "hard" ->
                    /\ [actor |-> c.actor, action |-> "RevokeCredential", canary |-> "hard"] \in outbox
                    /\ IF IsAiTarpitSink(c.actor)
                       THEN [actor |-> c.actor, action |-> "TarpitIp", canary |-> "hard"] \in outbox
                       ELSE [actor |-> c.actor, action |-> "DropIp", canary |-> "hard"] \in outbox
                    /\ containment[c.actor] = "Blocked"
                 [] c.kind = "kernel_workload" ->
                    /\ [actor |-> c.actor, action |-> "IsolateWorkload", canary |-> "kernel_workload"] \in outbox
                    /\ containment[c.actor] = "Blocked"
                    /\ c.actor \notin l3_dropped

InvPassiveOnlyAlphabet ==
    /\ emitted_payloads \subseteq PassivePayloadSet
    /\ emitted_payloads \cap ActivePayloadSet = {}

InvSentinelNeverBlocksDirectly ==
    \A cmd \in outbox :
        cmd.canary = "edge_sentinel"
        => cmd.action \in {"AuditOnly", "TarpitIp", "TarpitCidr"}

(* A detect-only kernel policy reports; only a kernel canary trip isolates a workload. *)
InvDetectPolicyNeverIsolates ==
    /\ \A cmd \in outbox :
        cmd.canary = "kernel_report" => cmd.action = "AuditOnly"
    /\ \A a \in WorkloadActors :
        containment[a] = "Blocked"
        => \E c \in tripped_canary : c.actor = a /\ c.kind = "kernel_workload"

(* Action property: containment never downgrades within an active TTL epoch. *)
EpochMonotonicStep ==
    \A a \in Actors :
        (epoch_ttl[a] > 0 /\ epoch_ttl'[a] > 0)
        => Rank(containment'[a]) >= Rank(containment[a])

PropEpochMonotonic == [][EpochMonotonicStep]_vars

(* Action property: a step that ends a running epoch leaves nothing that drops the actor. *)
EpochEndStep ==
    \A a \in Actors \ Allowlist :
        (epoch_ttl[a] > 0 /\ epoch_ttl'[a] = 0)
        => (a \notin l3_dropped' /\ xdp_blocklist'[a] = "NONE" /\ xdp_cidr_blocklist'[a] = "NONE")

PropNothingOutlivesItsBan == [][EpochEndStep]_vars

=============================================================================
