---------------------------- MODULE HaldirRelease ----------------------------
(*
 * How ONE address or prefix leaves the drivers again: after an unban, when its ban
 * ends, and how its kernel entry comes back after a reboot.
 *
 * HaldirOutbox.tla brings a ban to every sink; here the same worker takes it back.
 * A driver keeps an entry of its own, which the ban table and SQLite know nothing
 * about. Refined by OutboxWorker (haldir-enforce: worker.rs, release.rs, restore.rs)
 * and by the table `driver_releases` with op_confirm_command and op_unban in
 * haldir-storage.
 *
 *   - `ban`      number of the ban in force in the ban table, 0 = none
 *   - `tomb`     the unban tombstone: the table refuses bans up to this number
 *   - `rows`     bans saved in the outbox, `pending` those not delivered yet
 *   - `unsaved`  bans whose row is still on its way to SQLite
 *   - `claimed`  the row the worker holds a copy of, `told` the groups it went to
 *   - `telling`  the ban a group's drivers are being told, 0 = the turn is free
 *   - `entry`    the ban a driver keeps an entry for
 *   - `due`      the saved release: 0 = none, n = when ban n ends, Now = at once
 *   - `ended`, `lifted`  bans whose time is over, bans ended by a saved unban
 *   - `cut_short`  the daemon stopped in the middle of an unban: nobody was told that it
 *                  worked, and the ban is back after the start (history variable)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Layers,
    Remote,      \* asked over the network; the others are drivers of this host
    Lasting,     \* the entry has no time limit of its own: pf, a Cloudflare list
    Volatile,    \* the entry is in kernel memory and is lost with a reboot
    MaxBans

ASSUME Remote \subseteq Layers
ASSUME Lasting \subseteq Layers
ASSUME Volatile \subseteq Layers
ASSUME MaxBans \in Nat /\ MaxBans >= 1

Bans == 1..MaxBans
Now == MaxBans + 1
Groups == {"host", "remote"}
Members(g) == IF g = "remote" THEN Remote ELSE Layers \ Remote
GroupOf(l) == IF l \in Remote THEN "remote" ELSE "host"
Max(a, b) == IF a > b THEN a ELSE b
Later(d, n) == IF d = Now THEN n ELSE Max(d, n)

VARIABLES
    ban, tomb, issued, unsaved, rows, pending, claimed, told, refused, telling,
    entry, due, ended, lifted, cut_short, lifting, restoring, running, up

table == <<ban, tomb, issued>>
store == <<unsaved, rows, pending>>
worker == <<claimed, told, refused, telling>>
history == <<ended, lifted, cut_short>>
vars == <<table, store, worker, entry, due, history, lifting, restoring, running, up>>

TypeOK ==
    /\ ban \in 0..MaxBans
    /\ tomb \in 0..MaxBans
    /\ issued \in 0..MaxBans
    /\ unsaved \subseteq Bans
    /\ rows \subseteq Bans
    /\ pending \subseteq rows
    /\ claimed \in 0..MaxBans
    /\ told \subseteq Groups
    /\ refused \in BOOLEAN
    /\ telling \in [Groups -> 0..MaxBans]
    /\ entry \in [Layers -> 0..MaxBans]
    /\ due \in [Layers -> 0..Now]
    /\ ended \subseteq Bans
    /\ lifted \subseteq Bans
    /\ cut_short \in BOOLEAN
    /\ lifting \in BOOLEAN
    /\ restoring \in BOOLEAN
    /\ running \in BOOLEAN
    /\ up \in [Layers -> BOOLEAN]

Init ==
    /\ ban = 0 /\ tomb = 0 /\ issued = 0
    /\ unsaved = {} /\ rows = {} /\ pending = {}
    /\ claimed = 0 /\ told = {} /\ refused = FALSE
    /\ telling = [g \in Groups |-> 0]
    /\ entry = [l \in Layers |-> 0]
    /\ due = [l \in Layers |-> 0]
    /\ ended = {} /\ lifted = {} /\ cut_short = FALSE
    /\ lifting = FALSE /\ restoring = FALSE
    /\ running = TRUE
    /\ up \in [Layers -> BOOLEAN]

-----------------------------------------------------------------------------
(* Bans, and the clock *)

(* The table has a ban at once, SQLite a moment later. *)
Ban ==
    /\ running /\ ban = 0 /\ issued < MaxBans
    /\ ban' = issued + 1 /\ issued' = issued + 1
    /\ unsaved' = unsaved \cup {issued + 1}
    /\ UNCHANGED <<tomb, rows, pending, worker, entry, due, history, lifting,
                   restoring, running, up>>

(* A ban that an unban overtook on the way is not saved: a restart would bring it back. *)
Save(n) ==
    /\ running /\ n \in unsaved
    /\ unsaved' = unsaved \ {n}
    /\ LET fresh == {n} \ lifted IN
         rows' = rows \cup fresh /\ pending' = pending \cup fresh
    /\ UNCHANGED <<table, worker, entry, due, history, lifting, restoring, running, up>>

(*
 * An entry with a time limit ends with the ban; a lasting one does not. Bans end in the
 * order they came: the ban table keeps the longer one of two for the same target.
 *)
BanEnds(n) ==
    /\ n \in Bans /\ n <= issued /\ n \notin ended /\ 1..(n - 1) \subseteq ended
    /\ ended' = ended \cup {n}
    /\ ban' = IF ban = n THEN 0 ELSE ban
    /\ entry' = [l \in Layers |-> IF entry[l] = n /\ l \notin Lasting THEN 0 ELSE entry[l]]
    /\ UNCHANGED <<tomb, issued, store, worker, due, lifted, cut_short, lifting, restoring, running, up>>

LayerChanges(l) ==
    /\ up' = [up EXCEPT ![l] = ~@]
    /\ UNCHANGED <<table, store, worker, entry, due, history, lifting, restoring, running>>

-----------------------------------------------------------------------------
(* Unban *)

(* First the ban table, which remembers it, *)
UnbanMemory ==
    /\ running /\ ~lifting /\ issued > tomb
    /\ ban' = 0 /\ tomb' = issued /\ lifting' = TRUE
    /\ UNCHANGED <<issued, store, worker, entry, due, history, restoring, running, up>>

(* then SQLite, where the same transaction asks every driver for a release. *)
UnbanSaved ==
    /\ running /\ lifting
    /\ rows' = {n \in rows : n > tomb} /\ pending' = {n \in pending : n > tomb}
    /\ lifted' = lifted \cup 1..tomb
    /\ due' = [l \in Layers |-> Now]
    /\ lifting' = FALSE
    /\ UNCHANGED <<table, unsaved, worker, entry, ended, cut_short, restoring, running, up>>

-----------------------------------------------------------------------------
(* Outbox worker *)

Claim(n) ==
    /\ running /\ claimed = 0 /\ n \in pending
    /\ claimed' = n /\ told' = {} /\ refused' = FALSE
    /\ UNCHANGED <<table, store, telling, entry, due, history, lifting, restoring, running, up>>

(*
 * A group is told under its turn. The copy of the row may be old, so SQLite is asked
 * again whether the row is still there, and the same transaction saves when a lasting
 * entry has to leave, before there is one.
 *)
StartTelling(g) ==
    /\ running /\ claimed /= 0 /\ g \notin told /\ telling[g] = 0
    /\ IF claimed \in rows /\ claimed \notin ended
       THEN /\ telling' = [telling EXCEPT ![g] = claimed]
            /\ due' = [l \in Layers |->
                   IF l \in Members(g) \cap Lasting THEN Later(due[l], claimed) ELSE due[l]]
            /\ UNCHANGED told
       ELSE /\ told' = told \cup {g}
            /\ UNCHANGED <<telling, due>>
    /\ UNCHANGED <<table, store, claimed, refused, entry, history, lifting, restoring, running, up>>

(*
 * What a driver keeps after it was told ban `n`. This host's drivers take the verdict and
 * the time left from the ban table when it has a newer ban. A remote service adds the
 * command to what it has, and the later end counts.
 *)
Told(l, n) ==
    LET shown == Max(n, IF l \in Remote THEN entry[l] ELSE ban) IN
    IF shown \in ended /\ l \notin Lasting THEN 0 ELSE shown

(* A driver that does not answer may have taken the command all the same. *)
WriteEntries(g, wrote) ==
    entry' = [l \in Layers |->
        IF l \in Members(g) /\ (up[l] \/ l \in wrote) THEN Told(l, telling[g]) ELSE entry[l]]

FinishTelling(g) ==
    /\ running /\ telling[g] /= 0
    /\ \E wrote \in SUBSET Members(g) : WriteEntries(g, wrote)
    /\ refused' = (refused \/ \E l \in Members(g) : ~up[l])
    /\ telling' = [telling EXCEPT ![g] = 0]
    /\ told' = told \cup {g}
    /\ UNCHANGED <<table, store, claimed, due, history, lifting, restoring, running, up>>

FinishRow ==
    /\ running /\ claimed /= 0 /\ told = Groups
    /\ pending' = IF refused THEN pending ELSE pending \ {claimed}
    /\ claimed' = 0 /\ told' = {} /\ refused' = FALSE
    /\ UNCHANGED <<table, unsaved, rows, telling, entry, due, history, lifting,
                   restoring, running, up>>

-----------------------------------------------------------------------------
(* Releases and restored kernel entries, both under the turn of the group *)

Ripe(l) == due[l] = Now \/ due[l] \in ended

(* The driver keeps what a newer ban needs, until that one ends. *)
Release(l) ==
    /\ running /\ Ripe(l) /\ telling[GroupOf(l)] = 0
    /\ ban /= 0 \/ up[l]
    /\ due' = [due EXCEPT ![l] = ban]
    /\ entry' = [entry EXCEPT ![l] = IF ban = 0 THEN 0 ELSE @]
    /\ UNCHANGED <<table, store, worker, history, lifting, restoring, running, up>>

(* After a start, bans delivered earlier go to the kernel once more. *)
RestoreKernel ==
    /\ running /\ restoring /\ telling["host"] = 0
    /\ \A l \in Volatile : up[l]
    /\ IF ban \in rows \ pending
       THEN /\ entry' = [l \in Layers |-> IF l \in Volatile THEN ban ELSE entry[l]]
            /\ due' = [l \in Layers |-> IF l \in Volatile \cap Lasting THEN ban ELSE due[l]]
       ELSE UNCHANGED <<entry, due>>
    /\ restoring' = FALSE
    /\ UNCHANGED <<table, store, worker, history, lifting, running, up>>

-----------------------------------------------------------------------------
(* Stop and start *)

(* What a driver was being told may arrive although the daemon is gone. *)
Stop(reboot) ==
    /\ running
    /\ running' = FALSE
    /\ \E wrote \in SUBSET {l \in Layers : telling[GroupOf(l)] /= 0} :
         entry' = [l \in Layers |->
             IF reboot /\ l \in Volatile THEN 0
             ELSE IF l \in wrote THEN Told(l, telling[GroupOf(l)]) ELSE entry[l]]
    /\ ban' = 0 /\ tomb' = 0 /\ unsaved' = {}
    /\ claimed' = 0 /\ told' = {} /\ refused' = FALSE
    /\ telling' = [g \in Groups |-> 0]
    /\ cut_short' = (cut_short \/ lifting)
    /\ lifting' = FALSE /\ restoring' = FALSE
    /\ UNCHANGED <<issued, rows, pending, due, ended, lifted, up>>

Start ==
    /\ ~running
    /\ running' = TRUE /\ restoring' = TRUE
    /\ LET live == rows \ ended IN
         ban' = IF live = {} THEN 0 ELSE CHOOSE n \in live : \A m \in live : m <= n
    /\ UNCHANGED <<tomb, issued, store, worker, entry, due, history, lifting, up>>

Next ==
    \/ Ban
    \/ \E n \in Bans : Save(n) \/ BanEnds(n) \/ Claim(n)
    \/ \E l \in Layers : LayerChanges(l) \/ Release(l)
    \/ UnbanMemory \/ UnbanSaved
    \/ \E g \in Groups : StartTelling(g) \/ FinishTelling(g)
    \/ FinishRow \/ RestoreKernel
    \/ \E reboot \in BOOLEAN : Stop(reboot)
    \/ Start

Fairness ==
    /\ WF_vars(Start) /\ WF_vars(UnbanSaved) /\ WF_vars(FinishRow) /\ WF_vars(RestoreKernel)
    /\ \A n \in Bans : WF_vars(Save(n)) /\ WF_vars(Claim(n))
    /\ \A g \in Groups : WF_vars(StartTelling(g)) /\ WF_vars(FinishTelling(g))
    /\ \A l \in Layers : SF_vars(Release(l))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Properties *)

(* Whatever an unban or the clock leaves behind in a driver has a saved release, at
 * every moment and also while the daemon is down. In particular, a row that the worker
 * had claimed before the unban cannot bring the entry back once it was released. *)
InvUnbannedEntryIsDue ==
    \A l \in Layers : entry[l] \in lifted => due[l] /= 0

InvLastingEntryIsDue ==
    \A l \in Lasting : entry[l] /= 0 => due[l] /= 0

(* Releases never open a hole in a ban that is in force. *)
KeepStep ==
    \A l \in Layers :
        (ban /= 0 /\ ban' = ban /\ entry[l] = ban) => entry'[l] /= 0
PropBanInForceIsKept == [][KeepStep]_vars

Settled == <>[](running /\ \A l \in Layers : up[l])

(* An unbanned address, and one whose ban is over, leaves every driver that answers. If it
 * was banned again meanwhile, that ban decides, even if a crash lost it before it was saved. *)
BannedAgain(n) == \E m \in (n + 1)..issued : m \notin ended \cup lifted
LivenessUnbannedLeaves ==
    Settled => \A l \in Layers, n \in Bans :
        (n \in lifted /\ entry[l] = n) ~> (entry[l] /= n \/ BannedAgain(n))
LivenessEndedLeaves ==
    Settled => \A l \in Layers, n \in Bans :
        (n \in ended /\ entry[l] = n) ~> (entry[l] /= n \/ BannedAgain(n))

(* A saved ban in force is in every driver again, also after a reboot. *)
LivenessBanIsEverywhere ==
    Settled => \A n \in Bans :
        (n \in rows) ~>
            (n \in ended \cup lifted \/ cut_short \/ \A l \in Layers : entry[l] >= n)

=============================================================================
