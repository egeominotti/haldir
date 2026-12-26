---------------------------- MODULE HaldirRouter ----------------------------
(*
 * Haldir formal router, bulkhead, budget, and outbox liveness specification.
 *
 * Models Spec Sections 6.4, 6.7, and 8.1:
 *   - Bounded Tier 1 and Tier 2 LLM concurrency semaphores
 *   - Bounded per-session token budget
 *   - Strict bulkhead isolation between inline proxy permits and tarpit permits
 *   - The share of the inline permits that one client may hold
 *   - Zero LLM token spend on actors classified as Scanner
 *   - Transactional outbox eventual delivery under weak fairness WF_vars
 *     once the external enforcer is eventually healthy (<>[]enforcer_healthy)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sessions,
    Clients,          \* client addresses whose inline permits are counted
    MaxInline,
    MaxInlineShare,   \* inline permits that one of them may hold
    MaxTarpit,
    MaxT1,
    MaxT2,
    MaxSessionBudget,
    MaxOutbox

ASSUME MaxInline \in Nat /\ MaxInline >= 1
ASSUME MaxInlineShare \in 1..MaxInline
ASSUME MaxTarpit \in Nat /\ MaxTarpit >= 1
ASSUME MaxT1 \in Nat /\ MaxT1 >= 1
ASSUME MaxT2 \in Nat    \* 0 when no tier-2 endpoint is configured
ASSUME MaxSessionBudget \in Nat /\ MaxSessionBudget >= 2
ASSUME MaxOutbox \in Nat /\ MaxOutbox >= 1

ActorClasses == {"Scanner", "HumanAttacker", "AiAgent"}
OutboxIds == 1..MaxOutbox
T1TokenCost == 1
T2TokenCost == 2

VARIABLES
    inline_used,
    inline_held,
    tarpit_used,
    t1_used,
    t2_used,
    tokens_used,
    session_class,
    outbox_pending,
    outbox_delivered,
    enforcer_healthy

vars ==
    <<inline_used, inline_held, tarpit_used, t1_used, t2_used, tokens_used,
      session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

-----------------------------------------------------------------------------
(* Initial State & Type Invariant *)

TypeOK ==
    /\ inline_used \in 0..MaxInline
    /\ inline_held \in [Clients -> 0..MaxInline]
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
    /\ inline_held = [c \in Clients |-> 0]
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

(* An allowlisted client: only the bulkhead itself limits it, and nothing is counted for it. *)
AcquireInlineExempt ==
    /\ inline_used < MaxInline
    /\ inline_used' = inline_used + 1
    /\ UNCHANGED inline_held
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

AcquireInlineFor(c) ==
    /\ c \in Clients
    /\ inline_used < MaxInline
    /\ inline_held[c] < MaxInlineShare
    /\ inline_used' = inline_used + 1
    /\ inline_held' = [inline_held EXCEPT ![c] = @ + 1]
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

AcquireInline ==
    \/ AcquireInlineExempt
    \/ \E c \in Clients : AcquireInlineFor(c)

RECURSIVE SumHeld(_)
SumHeld(cs) ==
    IF cs = {} THEN 0
    ELSE LET c == CHOOSE x \in cs : TRUE IN inline_held[c] + SumHeld(cs \ {c})

(*
 * The response ended, the client went away, or it left the response unread for too long (the
 * permit is then taken back). The permit and the share it was counted against always go together.
 *)
ReleaseInlineExempt ==
    /\ inline_used > SumHeld(Clients)
    /\ inline_used' = inline_used - 1
    /\ UNCHANGED inline_held
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseInlineFor(c) ==
    /\ c \in Clients
    /\ inline_held[c] > 0
    /\ inline_used' = inline_used - 1
    /\ inline_held' = [inline_held EXCEPT ![c] = @ - 1]
    /\ UNCHANGED <<tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseInline ==
    \/ ReleaseInlineExempt
    \/ \E c \in Clients : ReleaseInlineFor(c)

AcquireTarpit ==
    /\ tarpit_used < MaxTarpit
    /\ tarpit_used' = tarpit_used + 1
    /\ UNCHANGED <<inline_used, inline_held, t1_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseTarpit ==
    /\ tarpit_used > 0
    /\ tarpit_used' = tarpit_used - 1
    /\ UNCHANGED <<inline_used, inline_held, t1_used, t2_used, tokens_used,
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
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t2_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseT1 ==
    /\ t1_used > 0
    /\ t1_used' = t1_used - 1
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t2_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

AcquireT2(s) ==
    /\ s \in Sessions
    /\ session_class[s] \in {"HumanAttacker", "AiAgent"}
    /\ t2_used < MaxT2
    /\ tokens_used[s] + T2TokenCost <= MaxSessionBudget
    /\ t2_used' = t2_used + 1
    /\ tokens_used' = [tokens_used EXCEPT ![s] = @ + T2TokenCost]
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseT2 ==
    /\ t2_used > 0
    /\ t2_used' = t2_used - 1
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used, tokens_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

(*
 * The client refused the call before sending it, so the slot and the reserved tokens both come
 * back. Slots do not record their session: letting any session with enough tokens get them back
 * allows more behaviours than the code has, and none fewer.
 *)
ReleaseT1Unsent(s) ==
    /\ s \in Sessions
    /\ t1_used > 0
    /\ tokens_used[s] >= T1TokenCost
    /\ t1_used' = t1_used - 1
    /\ tokens_used' = [tokens_used EXCEPT ![s] = @ - T1TokenCost]
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t2_used,
                   session_class, outbox_pending, outbox_delivered, enforcer_healthy>>

ReleaseT2Unsent(s) ==
    /\ s \in Sessions
    /\ t2_used > 0
    /\ tokens_used[s] >= T2TokenCost
    /\ t2_used' = t2_used - 1
    /\ tokens_used' = [tokens_used EXCEPT ![s] = @ - T2TokenCost]
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used,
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
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, outbox_delivered, enforcer_healthy>>

DeliverOutbox(c) ==
    /\ enforcer_healthy
    /\ c \in outbox_pending
    /\ outbox_pending' = outbox_pending \ {c}
    /\ outbox_delivered' = outbox_delivered \cup {c}
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used, t2_used, tokens_used,
                   session_class, enforcer_healthy>>

ToggleEnforcerHealth ==
    /\ enforcer_healthy' = ~enforcer_healthy
    /\ UNCHANGED <<inline_used, inline_held, tarpit_used, t1_used, t2_used, tokens_used,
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
    \/ \E s \in Sessions : ReleaseT1Unsent(s) \/ ReleaseT2Unsent(s)
    \/ \E s \in Sessions : FallbackTier0(s)
    \/ \E c \in OutboxIds : EnqueueOutbox(c)
    \/ \E c \in OutboxIds : DeliverOutbox(c)
    \/ ToggleEnforcerHealth

(*
 * Per-command weak fairness WF_vars(DeliverOutbox(c)) models an outbox worker
 * that continuously retries each pending idempotent command until delivered.
 * HaldirOutbox.tla checks that the order in which the worker takes them allows this.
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
    /\ (inline_used < MaxInline) => ENABLED AcquireInline

(* One client never holds more than its share, and a client below its share gets a free permit. *)
InvInlineClientShare ==
    /\ SumHeld(Clients) <= inline_used
    /\ \A c \in Clients :
        /\ inline_held[c] <= MaxInlineShare
        /\ (inline_used < MaxInline /\ inline_held[c] < MaxInlineShare)
            => ENABLED AcquireInlineFor(c)

InvNoScannerLlmSpend ==
    \A s \in Sessions :
        session_class[s] = "Scanner" => tokens_used[s] = 0

(* Action property: inline and tarpit permit counters never cross-modify each other. *)
BulkheadIndependenceStep ==
    /\ (tarpit_used' /= tarpit_used) => (inline_used' = inline_used /\ inline_held' = inline_held)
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
