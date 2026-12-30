# Decoys that hold

Status: in work on `main`, not released. Three steps, in this order. Each one is of use without the next.

## What is wrong today

Haldir is open source, so everything that is the same on every node is a list with which an attacker recognises it.

- In inline mode `GET /_internal/verify` answers on every site, with the same title. One request is enough.
- The refusals of the proxy itself (`invalid connection header`, `upstream unavailable`) are sentences that no other proxy has.
- The WordPress accounts, the internal API, the MCP server, the SSH machine and the database services each invent another company, and each the same one on every node.
- The SSH banner says OpenSSH 9.6, the key exchange offers what came with 9.9.
- A log always ends on 2026-12-22 at 04:17:38.
- `.htpasswd`, `id_rsa` and a database dump all hold the same `# internal staging configuration`.
- Every reader of a decoy gets the same key. When it is used, nobody can say who took it, and `haldir top` puts two strangers into one row.
- An address that is banned already can use a planted key without a trace: the ban answers first.
- Behind the first decoy there is nothing. A key that was found opens no door, so whoever tries it knows.

## Step 1: not to be recognised

**One invented company for each node** (`haldir-core/src/company.rs`). Name, people, hosts, addresses, AWS account, region, service, versions and wordings follow from the node secret. All decoys take what they say from there, so they confirm each other, and two nodes do not match. No brand, no real person, only private addresses and names below `.internal`, `.lan` and the like.

**A test that looks with the eyes of a suspicious visitor** (`haldir-http/tests/suspect_real.rs`, and one each in `haldir-ssh` and `haldir-decoy`). It starts several nodes with different secrets in front of the same app and compares their answers. A sentence that Haldir made up must not stand on more than eight of twelve nodes. What is allowed to be the same is what real software says too, in a short list with the reason for each entry.

Rules that follow:

- A path of Haldir's own never shadows a path of the site. The verification page moves to a path that follows from the node secret, and only decoys link to it.
- What the proxy refuses has an empty body, as with Caddy. The reason goes to the log.
- Dates come from the clock, in steps of an hour, so that two requests seconds apart get the same.
- An answer that pretends to be a program (OpenSSH, MySQL, WordPress) behaves like the version it names.
- `X-Request-Id` is a new value for each request and has nothing in common with the bait in `Link`.

`haldir top` says "an AI agent" for everybody who touched a trap, because the classifier uses that class to steer them into the tarpit. The class stays, the claim goes.

## Step 2: keys of one's own

**Every reader gets their own keys**: one bearer token, one API key, one AWS key pair for each address (IPv6: for each /64). They follow from the node secret and the address, so nothing has to be stored to recognise them, and all files that one reader opens hold the same ones, as in a real app.

- AWS keys carry the number of their account. Haldir encodes the invented account, so a key fits the `account_id` that stands beside it, and any key of that account is known to be ours.
- An event that leads into the tarpit saves the numbers of the keys which that address is given (`given_keys`, in `record_json`; the schema stays 6, older versions ignore the field).
- A planted key is recorded also when a banned address uses it, at most once an hour for each address and key. The ban does not change. This costs the scan for keys, on traffic that is banned already.
- Keys are recognised in `Basic`, `X-Auth-Token`, `Private-Token` and in `access_token=` too.
- `haldir top` and `haldir report` join addresses only through a personal key: who took it and who used it. A key that everybody gets (published `/.env` of an older version, keys planted by hand) joins nobody.

**Files hold what their name promises**: `.env`, `.htpasswd`, `.npmrc`, `id_rsa`, `/etc/passwd`, SQL dumps, `wp-config.php`, `docker-compose.yml`, `application.properties` and so on. `/.env` gives a decoy in the tarpit as well.

A link through a key is evidence that the key travelled, not that two addresses are one person. The wording says so.

## Step 3: something behind the first door

Only for visitors who are in the tarpit already.

1. A decoy file names an internal API of the same site and holds the token for it.
2. Without the token the API refuses, and says where the token is.
3. With it, it shows a masked export and the name of an archive.
4. The archive is a file as `openssl enc -aes-256-cbc -pbkdf2` writes it, closed with a PIN of six digits. Inside is one more key, which nobody has unless they broke the PIN. Haldir makes the archive once at the start; trying PINs costs the attacker and not us.

The pages of the maze fit the link that led to them, and use the page number that was asked for.

## Limits

- Whoever reads this repository knows how names are put together. The aim is that no single answer proves Haldir, not that nobody ever finds out.
- Memory and work per request are bounded. No slow hash that a visitor can start, nothing written to disk on a visitor's request beyond the events that exist today.
- No large model in the default path.
- Nothing that looks like customer data under a real brand: exports are masked, and everything in them is invented.

## Not taken from Trapman

The study of [Trapman](https://github.com/colombo-77/trapman) (Apache-2.0) gave the ideas of a consistent company, refusals that point on, and an archive with a PIN. No code or text is copied. Left out on purpose: slow hashes on request, reflected CORS, answers for every host name, full capture of requests, and joining attackers by callback address, which anybody can imitate.
