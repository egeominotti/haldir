//! Two mazes that no known program writes: what was changed in some part of the company, and what was rolled out in its cluster.
//! Both are lists with a page for every entry.

use crate::Company;
use crate::company::capital;

use super::look::{Look, Row, link, row_json, rows_json};
use super::maze::{Asked, Rendered, html_escape};
use super::shelf::Shelf;

/// Changes below whatever path was asked for.
pub(super) fn changes(company: &Company, asked: &Asked<'_>) -> Rendered {
    let (base, id) = asked.place().unwrap_or_else(|| (format!("/{}", company.service), None));
    let heading = capital(&base.rsplit('/').next().unwrap_or_default().replace(['-', '_'], " "));
    let shelf = Shelf::of(company, &format!("changes {base}"), asked.now_ms);
    let words = change_words(company);
    show(&shelf, asked, &base, &heading, id, &menu(company, &base), |record| {
        let what = words[shelf.number(record, "what", 0, words.len() as u64) as usize % words.len()];
        let machine = [&company.app, &company.db, &company.cache, &company.vault, &company.cluster][shelf.number(record, "where", 0, 5) as usize % 5];
        what.replace("{}", &machine.name)
    })
}

/// Rollouts, always in the same place of the site.
pub(super) fn rollouts(company: &Company, asked: &Asked<'_>) -> Rendered {
    let noun = company.choose("rollout noun", ["rollouts", "deployments", "releases", "deploys", "jobs", "builds"]);
    let base = format!("/{}/{noun}", company.choose("rollout place", ["admin", "console", "ops", "manage", "platform"]));
    let id = asked.place().filter(|(place, _)| *place == base).and_then(|(_, id)| id);
    let shelf = Shelf::of(company, "rollouts", asked.now_ms);
    let parts = company.choose("rollout parts", [["{}", "{}-worker", "{}-api"], ["{}-web", "{}-jobs", "gateway"], ["{}-service", "{}-cron", "auth"], ["{}-backend", "{}-frontend", "proxy"], ["{}", "{}-events", "search"]]);
    show(&shelf, asked, &base, &format!("{} {noun}", company.cluster.name), id, &[], |record| {
        let part = shelf.choose(record, "part", parts).replace("{}", company.service);
        format!("{part} {}.{}.{}", 1 + record / 400, record / 20 % 20, record % 20)
    })
}

/// Other lists next to the one at `base`, so that there is always more to look at.
fn menu(company: &Company, base: &str) -> Vec<String> {
    let above = base.rsplit_once('/').map_or("", |(above, _)| above);
    let words = company.choose("menu", [
        ["servers", "users", "invoices", "backups", "alerts"], ["orders", "customers", "stock", "reports", "logs"], ["sites", "queues", "certificates", "tickets", "storage"],
        ["accounts", "projects", "payments", "schedules", "networks"], ["inventory", "suppliers", "returns", "tasks", "hosts"], ["teams", "contracts", "usage", "databases", "incidents"],
    ]);
    words.iter().map(|word| format!("{above}/{word}")).filter(|other| other != base).collect()
}

/// Each node knows only some of them, or else one of them would say where it comes from.
fn change_words(company: &Company) -> [&'static str; 6] {
    company.choose("change words", [
        ["restart {}", "raise memory of {}", "patch kernel on {}", "add disk to {}", "rename {}", "new owner for {}"],
        ["{} upgraded", "{}: certificate renewed", "{}: firewall rule added", "{} moved to new rack", "{}: backup window changed", "{} rebooted"],
        ["Rotate password on {}", "Close port on {}", "Extend volume of {}", "Rebuild index on {}", "Drain {}", "Snapshot {}"],
        ["config push to {}", "monitoring for {}", "cleanup of {}", "access review {}", "failover test {}", "time sync on {}"],
        ["Replaced battery in {}", "Tuned limits on {}", "Archived logs of {}", "Updated agent on {}", "Reverted change on {}", "Checked replica of {}"],
        ["{} / new release", "{} / permissions", "{} / quota", "{} / network", "{} / cron", "{} / storage"],
    ])
}

/// What happened during a change, with the times at which it did.
fn log(shelf: &Shelf<'_>, record: u64, asked: &Asked<'_>) -> Vec<String> {
    let company = shelf.company;
    let lines = company.choose("log words", [
        ["connecting to {db}", "lock taken", "applied in {n} ms", "lock released"], ["start", "using {cache}", "{n} rows touched", "finished"],
        ["ticket checked", "plan has {n} steps", "secret read from {vault}", "all steps done"], ["queued", "picked up by {app}", "exit code 0 after {n} ms", "mail sent"],
        ["preflight ok", "writing to {db}", "verified {n} files", "clean"], ["begin", "{app} drained", "{n} connections moved", "end"],
    ]);
    let mut at = shelf.made(record);
    lines.iter().enumerate().map(|(step, line)| {
        at = at.after(shelf.number(record, &format!("step {step}"), 1, 40));
        let line = line.replace("{db}", &company.db.name).replace("{cache}", &company.cache.name).replace("{vault}", &company.vault.name).replace("{app}", &company.app.name)
            .replace("{n}", &shelf.number(record, "count", 12, 4_000).to_string());
        format!("{} {line}", if asked.json { at.iso() } else { at.time() })
    }).collect()
}

#[allow(clippy::too_many_arguments)]
fn show(shelf: &Shelf<'_>, asked: &Asked<'_>, base: &str, heading: &str, id: Option<u64>, menu: &[String], what: impl Fn(u64) -> String) -> Rendered {
    let (company, look) = (shelf.company, Look::of(shelf.company));
    let states = company.choose("states", [["done", "open", "failed"], ["ok", "running", "error"], ["applied", "pending", "rolled back"], ["success", "queued", "failure"], ["completed", "in progress", "aborted"]]);
    let row = |record: u64| {
        let person = &company.people[shelf.number(record, "who", 0, 4) as usize % 4];
        let state = if record == shelf.total { states[1] } else { states[if shelf.number(record, "state", 0, 9) == 0 { 2 } else { 0 }] };
        Row { id: shelf.id(record), link: format!("{base}/{}", shelf.id(record)), what: what(record), who: person.login.clone(), when: shelf.made(record), state }
    };
    let around: Vec<String> = menu.iter().map(|to| link(to, &capital(to.rsplit('/').next().unwrap_or_default()))).collect();
    let around = if around.is_empty() { String::new() } else { format!("<{0}>{1}</{0}>\n", company.choose("menu element", ["nav", "p", "header", "aside"]), around.join(" ")) };
    let menu = if asked.json { &[] } else { menu };
    let columns = company.choose("columns", [["ID", "Change", "By", "Date", "Status"], ["#", "What", "Who", "When", "State"], ["Number", "Description", "User", "Time", "Result"], ["Ref", "Summary", "Owner", "Changed", "Outcome"], ["No.", "Entry", "Author", "Created", "Phase"]]);
    if let Some(record) = id.and_then(|id| shelf.record(id)) {
        let row = row(record);
        let others = shelf.neighbours(record).map(|record| format!("{base}/{}", shelf.id(record)));
        let log = log(shelf, record, asked);
        let body = if asked.json {
            row_json(company, &row, &log, [&others[0], &others[1]])
        } else {
            let id = row.id.to_string();
            let when = row.when.sql();
            let cells = [&id, &row.what, &row.who, &when, row.state];
            let facts: Vec<Vec<String>> = columns.iter().zip(cells).map(|(name, cell)| vec![html_escape(name), html_escape(cell)]).collect();
            let inside = format!("{around}{}<pre>{}</pre>\n<p>{} {} {}</p>\n", look.table(&[], &facts), html_escape(&log.join("\n")), link(&others[0], look.pager[0]), link(&others[1], look.pager[1]), link(base, heading));
            look.page(company, &row.what, &inside)
        };
        let [older, newer] = others;
        return Rendered::new(asked.json, body, [older, newer, base.to_owned()].into_iter().chain(menu.iter().cloned()).collect());
    }
    let leaf = shelf.leaf(asked.number(&[look.page]).unwrap_or(1), company.number("rows", 5, 10));
    let rows: Vec<Row> = leaf.records.iter().map(|record| row(*record)).collect();
    let to = |page: u64| format!("{base}?{}={page}", look.page);
    let (older, newer) = ((leaf.page < leaf.last).then(|| to(leaf.page + 1)), (leaf.page > 1).then(|| to(leaf.page - 1)));
    let body = if asked.json {
        rows_json(company, &rows, leaf.page, shelf.total, older.as_deref())
    } else {
        let cells: Vec<Vec<String>> = rows.iter().map(|row| vec![link(&row.link, &row.id.to_string()), html_escape(&row.what), html_escape(&row.who), row.when.sql(), row.state.to_owned()]).collect();
        let summary = look.summary.replace("{a}", &leaf.page.to_string()).replace("{b}", &leaf.last.to_string()).replace("{n}", &shelf.total.to_string());
        let pager: Vec<String> = [(&older, look.pager[0]), (&newer, look.pager[1])].into_iter().filter_map(|(to, text)| Some(link(to.as_ref()?, text))).collect();
        look.page(company, heading, &format!("{around}<p>{summary}</p>\n{}<p>{}</p>\n", look.table(&columns, &cells), pager.join(" ")))
    };
    let links = rows.into_iter().map(|row| row.link).chain(older).chain(if asked.json { None } else { newer }).chain(menu.iter().cloned()).collect();
    Rendered::new(asked.json, body, links)
}
