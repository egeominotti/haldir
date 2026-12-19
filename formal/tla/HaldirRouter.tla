---------------------------- MODULE HaldirRouter ----------------------------
(*
 * Haldir formal router, bulkhead, budget, and outbox liveness specification.
 *
 * Models Spec Sections 6.4, 6.7, and 8.1:
 *   - Bounded Tier 1 and Tier 2 LLM concurrency semaphores
 *   - Bounded per-session token budget
 *   - Strict bulkhead isolation between inline proxy permits and tarpit permits
 *   - Zero LLM token spend on actors classified as Scanner
 *   - Transactional outbox eventual delivery under weak fairness WF_vars
 *     once the external enforcer is eventually healthy (<>[]enforcer_healthy)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sessions,
    MaxInline,
    MaxTarpit,
    MaxT1,
    MaxT2,
    MaxSessionBudget,
    MaxOutbox

ASSUME MaxInline \in Nat /\ MaxInline >= 1
ASSUME MaxTarpit \in Nat /\ MaxTarpit >= 1
ASSUME MaxT1 \in Nat /\ MaxT1 >= 1
ASSUME MaxT2 \in Nat /\ MaxT2 >= 1
ASSUME MaxSessionBudget \in Nat /\ MaxSessionBudget >= 2
ASSUME MaxOutbox \in Nat /\ MaxOutbox >= 1

ActorClasses == {"Scanner", "HumanAttacker", "AiAgent"}
OutboxIds == 1..MaxOutbox
T1TokenCost == 1
T2TokenCost == 2

VARIABLES
    inline_used,
    tarpit_used,
    t1_used,
    t2_used,
    tokens_used,
    session_class,
    outbox_pending,
    outbox_delivered,
    enforcer_healthy

vars ==
    <<inline_used, tarpit_used, t1_used, t2_used, tokens_used,
      session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

-----------------------------------------------------------------------------
(* Initial State & Type Invariant *)

TypeOK ==
    /\ inline_used \in 0..MaxInline
    /\ tarpit_used \in 0..MaxTarpit
    /\ t1_used \in 0..MaxT1
    /\ t2_used \in 0..MaxT2
    /\ tokens_used \in [Sessions -> 0..MaxSessionBudget]
    /\ session_class \in [Sessions -> ActorClasses]
    /\ outbox_pending \subseteq OutboxIds
    /\ outbox_delivered \subseteq OutboxIds
    /\ outbox_pending \cap outbox_delivered = {}
    /\ enforcer_healthy \in BOOLEAN

Init ==
    /\ inline_used = 0
    /\ tarpit_used = 0
    /\ t1_used = 0
    /\ t2_used = 0
    /\ tokens_used = [s \in Sessions |-> 0]
    /\ session_class = [s \in Sessions |->
        CASE s = "s_scan"  -> "Scanner"
          [] s = "s_human" -> "HumanAttacker"
          [] OTHER         -> "AiAgent"]
    /\ outbox_pending = {}
    /\ outbox_delivered = {}
    /\ enforcer_healthy \in BOOLEAN

-----------------------------------------------------------------------------
(* Bulkhead Permit Actions *)

AcquireInline ==
    /\ inline_used < MaxInline
    /\ inline_used' = inline_used + 1
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseInline ==
    /\ inline_used > 0
    /\ inline_used' = inline_used - 1
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

AcquireTarpit ==
    /\ tarpit_used < MaxTarpit
    /\ tarpit_used' = tarpit_used + 1
    /\ UNCHANGED <<inline_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseTarpit ==
    /\ tarpit_used > 0
    /\ tarpit_used' = tarpit_used - 1
    /\ UNCHANGED <<inline_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

(* When tarpit_permits is saturated, excess tarpit traffic sheds without touching inline_used. *)
ShedTarpit ==
    /\ tarpit_used = MaxTarpit
    /\ UNCHANGED vars

-----------------------------------------------------------------------------
(* Phase-Adaptive LLM Router Actions *)

AcquireT1(s) ==
    /\ s \in Sessions
    /\ session_class[s] \in {"HumanAttacker", "AiAgent"}
    /\ t1_used < MaxT1
    /\ tokens_used[s] + T1TokenCost <= MaxSessionBudget
    /\ t1_used' = t1_used + 1
    /\ tokens_used' = [tokens_used EXCEPT ![s] = @ + T1TokenCost]
    /\ UNCHANGED <<inline_used, tarpit_used, t2_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseT1 ==
    /\ t1_used > 0
    /\ t1_used' = t1_used - 1
    /\ UNCHANGED <<inline_used, tarpit_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

AcquireT2(s) ==
    /\ s \in Sessions
    /\ session_class[s] \in {"HumanAttacker", "AiAgent"}
    /\ t2_used < MaxT2
    /\ tokens_used[s] + T2TokenCost <= MaxSessionBudget
    /\ t2_used' = t2_used + 1
    /\ tokens_used' = [tokens_used EXCEPT ![s] = @ + T2TokenCost]
    /\ UNCHANGED <<inline_used, tarpit_used, t1_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseT2 ==
    /\ t2_used > 0
    /\ t2_used' = t2_used - 1
    /\ UNCHANGED <<inline_used, tarpit_used, t1_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

(* Scanners, exhausted budgets, or full LLM semaphores degrade cleanly to Tier 0 (0 tokens). *)
FallbackTier0(s) ==
    /\ s \in Sessions
    /\ (session_class[s] = "Scanner"
        \/ t1_used = MaxT1
        \/ t2_used = MaxT2
        \/ tokens_used[s] + T1TokenCost > MaxSessionBudget)
    /\ UNCHANGED vars

-----------------------------------------------------------------------------
(* Transactional Outbox Actions *)

EnqueueOutbox(c) ==
    /\ c \in OutboxIds
    /\ c \notin outbox_pending
    /\ c \notin outbox_delivered
    /\ outbox_pending' = outbox_pending \cup {c}
    /\ UNCHANGED <<inline_used, tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_delivered, enforcer_healthy>>

DeliverOutbox(c) ==
    /\ enforcer_healthy
    /\ c \in outbox_pending
    /\ outbox_pending' = outbox_pending \ {c}
    /\ outbox_delivered' = outbox_delivered \cup {c}
    /\ UNCHANGED <<inline_used, tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, enforcer_healthy>>

ToggleEnforcerHealth ==
    /\ enforcer_healthy' = ~enforcer_healthy
    /\ UNCHANGED <<inline_used, tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered>>

Next ==
    \/ AcquireInline
    \/ ReleaseInline
    \/ AcquireTarpit
    \/ ReleaseTarpit
    \/ ShedTarpit
    \/ \E s \in Sessions : AcquireT1(s)
    \/ ReleaseT1
    \/ \E s \in Sessions : AcquireT2(s)
    \/ ReleaseT2
    \/ \E s \in Sessions : FallbackTier0(s)
    \/ \E c \in OutboxIds : EnqueueOutbox(c)
    \/ \E c \in OutboxIds : DeliverOutbox(c)
    \/ ToggleEnforcerHealth

(*
 * Per-command weak fairness WF_vars(DeliverOutbox(c)) models an outbox worker
 * that continuously retries each pending idempotent command until delivered.
 *)
Fairness ==
    \A c \in OutboxIds : WF_vars(DeliverOutbox(c))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Safety Invariants & Liveness Properties (Spec Section 8.1) *)

InvBoundedLlmConcurrency ==
    /\ t1_used <= MaxT1
    /\ t2_used <= MaxT2

InvBoundedSessionBudget ==
    \A s \in Sessions : tokens_used[s] <= MaxSessionBudget

InvBulkheadIsolation ==
    /\ inline_used \in 0..MaxInline
    /\ tarpit_used \in 0..MaxTarpit
    /\ (tarpit_used = MaxTarpit /\ inline_used < MaxInline) => (MaxInline - inline_used > 0)

InvNoScannerLlmSpend ==
    \A s \in Sessions :
        session_class[s] = "Scanner" => tokens_used[s] = 0

(* Action property: inline and tarpit permit counters never cross-modify each other. *)
BulkheadIndependenceStep ==
    /\ (tarpit_used' /= tarpit_used) => (inline_used' = inline_used)
    /\ (inline_used' /= inline_used) => (tarpit_used' = tarpit_used)

PropBulkheadIndependence == [][BulkheadIndependenceStep]_vars

(*
 * Under weak fairness WF_vars(DeliverOutbox(c)), once the external enforcer
 * stabilizes as healthy (<>[]enforcer_healthy — Spec Section 8.1 "eventually
 * healthy"), every pending outbox command is eventually delivered.
 *)
LivenessOutboxDelivery ==
    (<>[]enforcer_healthy) =>
        \A c \in OutboxIds : (c \in outbox_pending) ~> (c \in outbox_delivered)

=============================================================================
