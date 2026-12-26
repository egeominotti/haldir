---------------------------- MODULE HaldirOutbox ----------------------------
(*
 * Delivery of enforcement commands to several sinks by one outbox worker.
 *
 * HaldirRouter.tla has one enforcer that is healthy or not and assumes, through
 * WF_vars(DeliverOutbox(c)), that every pending command keeps being tried. What
 * that takes when sinks fail one by one is checked here. Refined by the claim
 * query in haldir-storage (store/ops_outbox.rs) and by OutboxWorker::run_once.
 *
 *   - `fresh`     commands never tried, oldest first
 *   - `retries`   commands tried before, longest due first: a failed attempt and
 *                 a requeued dead letter both go to the end
 *   - `accepted`  the sinks that have the command, stored with the row when an
 *                 attempt fails and kept by the worker until then
 *   - `received`  how often a sink accepted the command (history variable)
 *   - `over`      the ban ended
 *   - `called_late` a sink was sent a ban that was over (history variable)
 *)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Cmds,
    Sinks,
    HostSinks,      \* the drivers of this host: ban table, OS firewall, XDP
    MaxAttempts

ASSUME MaxAttempts \in Nat /\ MaxAttempts >= 1
ASSUME HostSinks \subseteq Sinks

VARIABLES
    fresh,
    retries,
    dead,
    attempts,
    accepted,
    received,
    over,
    called_late,
    retry_turn,
    up

vars == <<fresh, retries, dead, attempts, accepted, received, over,
          called_late, retry_turn, up>>

-----------------------------------------------------------------------------
(* Helpers *)

Range(q) == {q[i] : i \in 1..Len(q)}
Stored == Range(fresh) \cup Range(retries) \cup dead

TypeOK ==
    /\ Range(fresh) \subseteq Cmds
    /\ Range(retries) \subseteq Cmds
    /\ dead \subseteq Cmds
    /\ Len(fresh) + Len(retries) + Cardinality(dead) = Cardinality(Stored)
    /\ attempts \in [Cmds -> 0..MaxAttempts]
    /\ accepted \in [Cmds -> SUBSET Sinks]
    /\ received \in [Cmds -> [Sinks -> 0..2]]
    /\ over \in [Cmds -> BOOLEAN]
    /\ called_late \in BOOLEAN
    /\ retry_turn \in BOOLEAN
    /\ up \in [Sinks -> BOOLEAN]

Init ==
    /\ fresh = <<>>
    /\ retries = <<>>
    /\ dead = {}
    /\ attempts = [c \in Cmds |-> 0]
    /\ accepted = [c \in Cmds |-> {}]
    /\ received = [c \in Cmds |-> [s \in Sinks |-> 0]]
    /\ over = [c \in Cmds |-> FALSE]
    /\ called_late = FALSE
    /\ retry_turn = FALSE
    /\ up \in [Sinks -> BOOLEAN]

-----------------------------------------------------------------------------
(* Environment *)

(* A new ban, also one that reuses the row of an earlier ban of the same offender. *)
Enqueue(c) ==
    /\ c \notin Stored
    /\ fresh' = Append(fresh, c)
    /\ attempts' = [attempts EXCEPT ![c] = 0]
    /\ accepted' = [accepted EXCEPT ![c] = {}]
    /\ received' = [received EXCEPT ![c] = [s \in Sinks |-> 0]]
    /\ over' = [over EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<retries, dead, called_late, retry_turn, up>>

BanEnds(c) ==
    /\ c \in Stored
    /\ ~over[c]
    /\ over' = [over EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<fresh, retries, dead, attempts, accepted, received,
                   called_late, retry_turn, up>>

SinkChanges(s) ==
    /\ up' = [up EXCEPT ![s] = ~@]
    /\ UNCHANGED <<fresh, retries, dead, attempts, accepted, received, over,
                   called_late, retry_turn>>

-----------------------------------------------------------------------------
(* Outbox worker *)

(*
 * One attempt. Rows leave the queue by `fresh2` and `rest`, the queues without
 * `c`. A ban that is over is acknowledged without calling anybody. Otherwise
 * only the sinks that do not have it yet are called.
 *)
Attempt(c, fresh2, rest) ==
    LET todo == IF over[c] THEN {} ELSE Sinks \ accepted[c]
        took == {s \in todo : up[s]}
        done == over[c] \/ took = todo
        last == attempts[c] + 1 >= MaxAttempts
    IN
        /\ accepted' = [accepted EXCEPT ![c] = @ \cup took]
        /\ received' = [received EXCEPT ![c] =
               [s \in Sinks |-> IF s \in took THEN received[c][s] + 1 ELSE received[c][s]]]
        /\ called_late' = (called_late \/ (over[c] /\ todo /= {}))
        /\ fresh' = fresh2
        /\ retries' = IF done \/ last THEN rest ELSE Append(rest, c)
        /\ dead' = IF ~done /\ last THEN dead \cup {c} ELSE dead
        /\ attempts' = [attempts EXCEPT ![c] = IF done THEN 0 ELSE @ + 1]
        /\ UNCHANGED <<over, up>>

(*
 * The drivers of this host get every claimed command before a remote sink is asked
 * about any of them. A remote sink can take its whole timeout for each command, and
 * commands left for the next batch when time is up stay in their queue.
 *)
TellHost(c) ==
    /\ c \in Range(fresh) \cup Range(retries)
    /\ ~over[c]
    /\ \E s \in HostSinks \ accepted[c] :
        /\ up[s]
        /\ accepted' = [accepted EXCEPT ![c] = @ \cup {s}]
        /\ received' = [received EXCEPT ![c][s] = @ + 1]
    /\ called_late' = (called_late \/ over[c])
    /\ UNCHANGED <<fresh, retries, dead, attempts, over, retry_turn, up>>

(*
 * New commands go first, and a batch keeps one place for a retry. The model
 * takes the smallest batch with both, two rows: after a new command, a retry.
 *)
TryFresh ==
    /\ fresh /= <<>>
    /\ (~retry_turn \/ retries = <<>>)
    /\ Attempt(Head(fresh), Tail(fresh), retries)
    /\ retry_turn' = TRUE

TryRetry ==
    /\ retries /= <<>>
    /\ (retry_turn \/ fresh = <<>>)
    /\ Attempt(Head(retries), fresh, Tail(retries))
    /\ retry_turn' = FALSE

Worker == TryFresh \/ TryRetry

(* Self-healing brings back dead letters whose ban still runs. Who has them stays known. *)
Requeue(c) ==
    /\ c \in dead
    /\ ~over[c]
    /\ dead' = dead \ {c}
    /\ retries' = Append(retries, c)
    /\ attempts' = [attempts EXCEPT ![c] = 0]
    /\ UNCHANGED <<fresh, accepted, received, over, called_late, retry_turn, up>>

Prune(c) ==
    /\ c \in dead
    /\ over[c]
    /\ dead' = dead \ {c}
    /\ attempts' = [attempts EXCEPT ![c] = 0]
    /\ UNCHANGED <<fresh, retries, accepted, received, over, called_late, retry_turn, up>>

Next ==
    \/ \E c \in Cmds : Enqueue(c) \/ BanEnds(c) \/ TellHost(c) \/ Requeue(c) \/ Prune(c)
    \/ \E s \in Sinks : SinkChanges(s)
    \/ Worker

Fairness ==
    /\ WF_vars(Worker)
    /\ \A c \in Cmds : WF_vars(Requeue(c)) /\ WF_vars(Prune(c))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Properties *)

(* A sink that has a command is not sent it again: Slack would show it twice. *)
InvAcceptedOnce ==
    \A c \in Cmds, s \in Sinks : received[c][s] <= 1

(* No sink applies a ban that is over, which would block the address once more. *)
InvNothingDeliveredLate == ~called_late

(* A new command is tried even if every sink stays down and self-healing never stops. *)
LivenessNewCommandIsTried ==
    \A c \in Cmds : (c \in Range(fresh)) ~> (c \notin Range(fresh))

(* Remote sinks that are down for good do not keep a command from this host. *)
LivenessHostGetsIt ==
    (<>[](\A s \in HostSinks : up[s])) =>
        \A c \in Cmds : (c \in Stored) ~> (over[c] \/ HostSinks \subseteq accepted[c])

(* Once the sinks stay up, whatever is stored reaches all of them, however many bans follow. *)
LivenessEverySinkGetsIt ==
    (<>[](\A s \in Sinks : up[s])) =>
        \A c \in Cmds : (c \in Stored) ~> (over[c] \/ accepted[c] = Sinks)

=============================================================================
