---------------------------- MODULE HaldirOffense ----------------------------
(*
 * Repeat-offender TTL escalation for ONE client address (an IPv4 host or a
 * configured IPv6 prefix) shared by several sessions (IP + fingerprint).
 *
 * HaldirSafety.tla deliberately keeps actors non-interfering and abstracts ban
 * length to MaxTtl; the coupling between sessions of one address lives here.
 * Refined by haldir-core::classifier::offense (OffenseLedger), the SQLite table
 * `offense_history`, and BanTable::recent_session_count_*.
 *
 *   - `epoch`  remaining time of the offence being punished: findings inside it
 *              are the same offence, whichever session they come from
 *   - `quiet`  remaining time before the history is forgotten
 *   - `ban`    remaining session ban; `recent` is the part of it that counts for
 *              NAT escalation, i.e. what the ban would last without escalation
 *   - `saved_*` the durable copy, written in the same transaction as the ban
 *   - `before`  sessions whose ban is older than the last unban of the address or prefix
 *               as a whole (history variable), `ignored` those the table knows about
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sessions,
    BaseTtl,
    MaxTtl,
    MaxCount,
    QuietPeriod,
    NatThreshold

ASSUME BaseTtl \in Nat /\ BaseTtl >= 1
ASSUME MaxTtl \in Nat /\ MaxTtl >= BaseTtl
ASSUME MaxCount \in Nat /\ MaxCount >= 2
ASSUME QuietPeriod \in Nat /\ QuietPeriod >= 1
ASSUME NatThreshold \in Nat /\ NatThreshold >= 2

VARIABLES
    count,
    epoch,
    quiet,
    ban,
    recent,
    ip_ban,
    saved_count,
    saved_epoch,
    saved_quiet,
    before,
    ignored,
    saved_ignored

ledger == <<count, epoch, quiet>>
saved == <<saved_count, saved_epoch, saved_quiet>>
lifts == <<before, ignored, saved_ignored>>
vars == <<count, epoch, quiet, ban, recent, ip_ban, saved_count, saved_epoch, saved_quiet, lifts>>

-----------------------------------------------------------------------------
(* Helpers *)

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
Dec(n) == IF n = 0 THEN 0 ELSE n - 1

Ttl(n) == Min(BaseTtl * (2 ^ (n - 1)), MaxTtl)

Banned(s) == ban[s] > 0 \/ ip_ban > 0

(* Sessions that count towards a ban of the address: `r` how long each does, `not` who never. *)
Counting(r, not) == {s \in Sessions \ not : r[s] > 0}

(* A ban made after the unban counts, whatever the session did before. *)
CountAgain(s) ==
    /\ before' = before \ {s} /\ ignored' = ignored \ {s} /\ saved_ignored' = saved_ignored \ {s}

(* `quiet` runs from the end of the last ban, so it includes the ban itself. *)
MaxQuiet == MaxTtl + QuietPeriod

TypeOK ==
    /\ count \in 0..MaxCount
    /\ epoch \in 0..MaxTtl
    /\ quiet \in 0..MaxQuiet
    /\ ban \in [Sessions -> 0..MaxTtl]
    /\ recent \in [Sessions -> 0..BaseTtl]
    /\ ip_ban \in 0..MaxTtl
    /\ saved_count \in 0..MaxCount
    /\ saved_epoch \in 0..MaxTtl
    /\ saved_quiet \in 0..MaxQuiet
    /\ before \subseteq Sessions
    /\ ignored \subseteq Sessions
    /\ saved_ignored \subseteq Sessions

Init ==
    /\ count = 0
    /\ epoch = 0
    /\ quiet = 0
    /\ ban = [s \in Sessions |-> 0]
    /\ recent = [s \in Sessions |-> 0]
    /\ ip_ban = 0
    /\ saved_count = 0
    /\ saved_epoch = 0
    /\ saved_quiet = 0
    /\ before = {} /\ ignored = {} /\ saved_ignored = {}

-----------------------------------------------------------------------------
(* Actions *)

(*
 * A finding, exploit trap or canary on a session that is not banned. It opens a
 * new offence only when the previous one has been served; otherwise the session
 * is banned as part of the current offence and does not prolong it.
 * `kept` is FALSE when the persistence bulkhead is full and the write is dropped.
 *)
Offend(s, kept) ==
    /\ ~Banned(s)
    /\ LET n == IF epoch > 0 THEN count ELSE Min(count + 1, MaxCount)
           ttl == Ttl(n)
           nextRecent == [recent EXCEPT ![s] = BaseTtl]
       IN
       /\ count' = n
       /\ epoch' = IF epoch > 0 THEN epoch ELSE ttl
       /\ quiet' = Max(quiet, ttl + QuietPeriod)
       /\ ban' = [ban EXCEPT ![s] = ttl]
       /\ recent' = nextRecent
       /\ ip_ban' = IF Cardinality(Counting(nextRecent, ignored \ {s})) >= NatThreshold
                    THEN ttl ELSE 0
    /\ CountAgain(s)
    /\ IF kept
       THEN saved_count' = count' /\ saved_epoch' = epoch' /\ saved_quiet' = quiet'
       ELSE UNCHANGED saved

(*
 * A session that is already banned trips again (a request already in flight, or
 * a hard canary after a tarpit). It is the same offence; the ban it renews keeps
 * that offence open. The history can be missing here when its write was dropped
 * before a restart, or when the ban came from a peer.
 *)
Aggravate(s, kept) ==
    /\ Banned(s)
    /\ LET n == Max(count, 1) IN
       /\ count' = n
       /\ epoch' = Max(epoch, Ttl(n))
       /\ quiet' = Max(quiet, Ttl(n) + QuietPeriod)
       /\ ban' = [ban EXCEPT ![s] = Max(ban[s], Ttl(n))]
       /\ recent' = [recent EXCEPT ![s] = BaseTtl]
    /\ UNCHANGED ip_ban
    /\ CountAgain(s)
    /\ IF kept
       THEN saved_count' = count' /\ saved_epoch' = epoch' /\ saved_quiet' = quiet'
       ELSE UNCHANGED saved

(* One time unit: bans end, and a quiet address is forgotten in memory and on disk. *)
Tick ==
    /\ epoch' = Dec(epoch)
    /\ quiet' = Dec(quiet)
    /\ count' = IF quiet <= 1 THEN 0 ELSE count
    /\ ban' = [s \in Sessions |-> Dec(ban[s])]
    /\ recent' = [s \in Sessions |-> Dec(recent[s])]
    /\ ip_ban' = Dec(ip_ban)
    /\ saved_epoch' = Dec(saved_epoch)
    /\ saved_quiet' = Dec(saved_quiet)
    /\ saved_count' = IF saved_quiet <= 1 THEN 0 ELSE saved_count
    /\ before' = Counting(recent', Sessions \ before)
    /\ ignored' = Counting(recent', Sessions \ ignored)
    /\ saved_ignored' = Counting(recent', Sessions \ saved_ignored)

(*
 * Bans are rehydrated from the outbox, the history from `offense_history`, unban times of
 * prefixes from `cidr_unbans`. Then the address is banned again if enough of its sessions
 * count, because the escalation itself may not have been saved.
 *)
Restart ==
    /\ count' = saved_count
    /\ epoch' = saved_epoch
    /\ quiet' = saved_quiet
    /\ ignored' = saved_ignored
    /\ ip_ban' = IF ip_ban = 0 /\ Cardinality(Counting(recent, saved_ignored)) >= NatThreshold
                 THEN BaseTtl ELSE ip_ban
    /\ UNCHANGED <<ban, recent, saved, before, saved_ignored>>

(* `haldir unban`, the admin endpoint and a federated peer unban are one transition. *)
Unban ==
    /\ count' = 0
    /\ epoch' = 0
    /\ quiet' = 0
    /\ ban' = [s \in Sessions |-> 0]
    /\ recent' = [s \in Sessions |-> 0]
    /\ ip_ban' = 0
    /\ saved_count' = 0
    /\ saved_epoch' = 0
    /\ saved_quiet' = 0
    /\ before' = {} /\ ignored' = {} /\ saved_ignored' = {}

(*
 * An unban of a prefix lifts the ban of the prefix and clears its history. Bans of single
 * sessions inside it stay, and the operator is told, but they no longer count.
 *)
UnbanPrefix ==
    /\ count' = 0
    /\ epoch' = 0
    /\ quiet' = 0
    /\ ip_ban' = 0
    /\ saved_count' = 0
    /\ saved_epoch' = 0
    /\ saved_quiet' = 0
    /\ before' = Counting(recent, {})
    /\ ignored' = Counting(recent, {})
    /\ saved_ignored' = Counting(recent, {})
    /\ UNCHANGED <<ban, recent>>

Next ==
    \/ \E s \in Sessions, kept \in BOOLEAN : Offend(s, kept)
    \/ \E s \in Sessions, kept \in BOOLEAN : Aggravate(s, kept)
    \/ Tick
    \/ Restart
    \/ Unban
    \/ UnbanPrefix

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants *)

(* History exists only for a bounded time after the last ban. *)
InvHistoryDecays ==
    /\ (count > 0) = (quiet > 0)
    /\ (saved_count > 0) = (saved_quiet > 0)

(* An offence never outlives the ban that opened it, and never the history. *)
InvEpochWithinHistory == epoch > 0 => (count > 0 /\ quiet > epoch)

(* Longer session bans never make a session count longer towards an address ban. *)
InvRecentWithinBan == \A s \in Sessions : recent[s] <= ban[s]

(* A burst inside one active offence is one offence, for every session. *)
BurstStep ==
    \A s \in Sessions, kept \in BOOLEAN :
        /\ (epoch > 0 /\ Offend(s, kept)) => (count' = count /\ epoch' = epoch)
        /\ (count > 0 /\ Aggravate(s, kept)) => count' = count
PropBurstIsOneOffence == [][BurstStep]_vars

(* Offending again after the ban ended is punished for longer, up to MaxTtl. *)
EscalationStep ==
    \A s \in Sessions, kept \in BOOLEAN :
        (epoch = 0 /\ count > 0 /\ Offend(s, kept))
        => (ban'[s] > Ttl(count) \/ ban'[s] = MaxTtl \/ count = MaxCount)
PropRepeatOffenderEscalates == [][EscalationStep]_vars

(* Escalation changes how long, never how wide: an address ban still needs
 * NatThreshold sessions banned within one unescalated TTL, all of them since the last
 * unban of the address: an operator who lifts it does not get it back for old bans. *)
ScopeStep ==
    (ip_ban = 0 /\ ip_ban' > 0)
    => Cardinality(Counting(recent', before')) >= NatThreshold
PropScopeNeverWidens == [][ScopeStep]_vars

(* After an unban nothing is left, in memory or for the next restart. *)
UnbanStep == (Unban \/ UnbanPrefix) => (ledger' = <<0, 0, 0>> /\ saved' = <<0, 0, 0>>)
PropUnbanForgets == [][UnbanStep]_vars

=============================================================================
