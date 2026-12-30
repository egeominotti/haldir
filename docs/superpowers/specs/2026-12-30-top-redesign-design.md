# `haldir top`, redesigned

Status: approved in three parts on 2026-12-30. Baseline: `v0.3.17`.

## Purpose

The operator opens `haldir top` a few times a day, for a short look. The first screen answers three questions in words: is all well, what changed since the last visit, and is there anything to do. From there one key opens an attacker, shows what they did and why they are banned, and lets the operator lift the ban.

The design follows studies of security operators and of alarm displays (Endsley 1995; Tharanathan 2012; HSE/EEMUA 191; Alahmadi 2022; Kersten 2023–2025; Anderson 2015). None of them tested a terminal interface for a deception proxy, so the result has to be tried with people.

## Screens

- **Home.** First line: the state in words. Second line: what is new since the last visit. Below: one row for each attacker of the last 24 hours, with what they touched and whether they are banned. Red appears only where the operator has to act. A ban that works is no alarm.
- **All bans (`b`).** Every ban in force, wherever it comes from: older than a day, whole networks, and those received from peers.
- **Story (`Enter`).** One attacker: the ban and its end, why, how strong the evidence is, the request, and what they did in order of time.
- **Totals (`t`).** Counters since the daemon started, with full words, and the request rate. A poll that failed is a gap in the trend, not a zero.
- **Lifting a ban (`u`).** The question appears below the story, which stays on screen. `y` lifts the ban. `Enter`, `n` and `Esc` keep it. The same holds for sending failed messages again (`x`).

`/` searches, `Space` pauses, `r` refreshes, `e` exports, `?` helps, `q` quits. The mouse works as before. All of it fits 80×24, stays readable without colour (`NO_COLOR`) and on light terminals.

## Data

| What | Source |
|---|---|
| Bans in force and their end | `GET /_haldir/admin/bans`, otherwise the saved ones |
| Events, reasons, start of a ban | `audit_events` |
| Method and path of the request | new: inside `record_json`, cleaned by `audit_safe_path` |
| Last visit | `$XDG_STATE_HOME/haldir/top-visits.json` (or `~/.local/state`), mode 0600 |
| State line | `/metrics` and the outbox counts |

**The daemon** adds `"request": {"method", "path"}` to the JSON of an event. The schema stays at version 6, older versions ignore the field, and a rollback needs nothing. Events without it show "path not recorded". Peers do not receive it.

**Attackers.** One row for each address; its sessions count as one. Addresses that `correlate_audit_records` links (a stolen credential used from elsewhere) share a row. Bans copied from peers or typed by an operator are no contacts. The window holds the newest 50,000 events of 24 hours; if there are more, the screen says so. After the first read only new rows are read, away from the interface loop.

**Words.** Each reason code has a sentence. An unknown code is shown as it is.

**Strength of the evidence:** a trap that people do not see, a pattern that harmless requests may share, a limit that many people behind one address can reach, or an estimate of the model.

## When something is missing

| Condition | First line |
|---|---|
| Daemon silent | red, with the time of the last answer; the data stays and is marked as old |
| Bans not delivered to the firewall or a service | red, `x` tries again |
| Database not readable | yellow: reasons and history are missing, and how to get them |
| Restart needed, trips not saved, requests let through unchecked | yellow, with what to do |
| `shadow_mode` (as the daemon says, not the file) | `WATCHING ONLY`, nobody new is blocked, and how many bans go on |

## Code

`crates/haldir-cli/src/top/` keeps the data and safety parts: client, discovery, metrics, live bans, unban, poller, sanitizing. The four tabs and their panels go. New units, each testable without a screen: `window` (events), `attackers` (grouping), `wording` (sentences), `health` (state line), `visits` (last visit). `--once` keeps its output and exit codes. `--demo` uses the new screens.

## Tests

Test first, with a real database and a real daemon, on a Proxmox VM. The guarantees of the old tests stay: no action on the wrong target, true numbers, no control characters from attackers, no symlink followed. New ones: a normal day shows no red, daemon stopped, database unreadable, shadow mode, `Enter` never lifts a ban, evidence visible in the question, 80×24 and 60 columns, no colour.

Speed with 500,000 events: first list in less than a second, and refreshes that never delay a key.

## Not included

Who lifted a ban and when stays in the log. The rate has no "usual range", because no history of it is kept. `--once` with one record for each line.
