//! How the pages of a maze look on a node: the frame around them, the words on them, and the names in their JSON.

use crate::Company;
use crate::decoys::Object;

use super::maze::html_escape;

pub(super) struct Look {
    /// Around the whole page, and of its table.
    classes: [&'static str; 2],
    style: &'static str,
    title: &'static str,
    /// Words for the pages before and after this one.
    pub(super) pager: [&'static str; 2],
    /// What stands above a list. `{a}`, `{b}`: this page and the last one, `{n}`: number of records.
    pub(super) summary: &'static str,
    /// Name of the number of the page in a link.
    pub(super) page: &'static str,
}

impl Look {
    pub(super) fn of(company: &Company) -> Self {
        Self {
            classes: company.choose("page classes", [
                ["container", "table table-striped"], ["section", "table is-striped is-fullwidth"], ["wrap", "grid"], ["content", "list"], ["main", "data"], ["ui container", "ui celled table"],
            ]),
            style: company.choose("page style", [
                "body{font:14px sans-serif;margin:2em}td,th{padding:4px 10px;text-align:left}",
                "body{max-width:70em;margin:auto;font-family:system-ui}table{width:100%}",
                "*{font-family:monospace}td{border-top:1px solid #ddd;padding:.3em .8em}",
                "body{background:#fafafa;color:#222;font:15px/1.5 Helvetica,Arial}th{background:#eee}",
                "table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:5px}",
                "body{margin:0 5%;font-size:.95rem}tr:hover{background:#f3f6ff}",
            ]),
            title: company.choose("page title", ["{h} - {c}", "{c} / {h}", "{h} | {c}", "{c}: {h}", "{h} ({c})", "{h}"]),
            pager: company.choose("page links", [["Older", "Newer"], ["Next", "Previous"], ["next page", "previous page"], ["More", "Back"], ["»", "«"], ["Forward", "Backward"]]),
            summary: company.choose("page summary", ["Page {a} of {b}", "{n} entries, newest first", "{n} in total", "{a}/{b}", "Showing page {a}, {n} rows", "{n} records on {b} pages"]),
            page: company.choose("page parameter", ["page", "p", "pg", "pageNumber", "page_no"]),
        }
    }

    pub(super) fn page(&self, company: &Company, heading: &str, inside: &str) -> String {
        let title = self.title.replace("{h}", &html_escape(heading)).replace("{c}", &company.title());
        format!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n<style>{}</style>\n</head>\n<body>\n<div class=\"{}\">\n<h1>{}</h1>\n{inside}</div>\n</body>\n</html>\n",
            self.style, self.classes[0], html_escape(heading),
        )
    }

    /// The cells are HTML already.
    pub(super) fn table(&self, head: &[&str], rows: &[Vec<String>]) -> String {
        let head: String = head.iter().map(|name| format!("<th>{}</th>", html_escape(name))).collect();
        let rows: String = rows.iter().map(|row| format!("<tr>{}</tr>\n", row.iter().map(|cell| format!("<td>{cell}</td>")).collect::<String>())).collect();
        format!("<table class=\"{}\">\n<thead><tr>{head}</tr></thead>\n<tbody>\n{rows}</tbody>\n</table>\n", self.classes[1])
    }
}

pub(super) fn link(path: &str, text: &str) -> String {
    format!("<a href=\"{}\">{}</a>", html_escape(path), html_escape(text))
}

/// A record in a list.
pub(super) struct Row {
    pub(super) id: u64,
    pub(super) link: String,
    pub(super) what: String,
    pub(super) who: String,
    pub(super) when: crate::Moment,
    pub(super) state: &'static str,
}

/// Names of the members of an answer in JSON: list, page, number of records, next page, and those of a record.
struct Names([&'static str; 10]);

impl Names {
    fn of(company: &Company) -> Self {
        Self(company.choose("json names", [
            ["items", "page", "total", "next", "id", "title", "owner", "updated_at", "status", "url"],
            ["data", "current_page", "total_count", "next_page_url", "id", "name", "user", "modified", "state", "link"],
            ["results", "page_number", "count", "next", "pk", "summary", "author", "created", "result", "detail_url"],
            ["records", "pageIndex", "totalRecords", "nextPage", "number", "description", "changedBy", "changedAt", "outcome", "href"],
            ["entries", "p", "size", "more", "key", "text", "by", "at", "ok", "self"],
            ["rows", "page_no", "row_count", "next_url", "uid", "subject", "assigned_to", "last_change", "phase", "path"],
        ]))
    }

    fn row(&self, row: &Row) -> Object {
        let [.., id, what, who, when, state, link] = self.0;
        Object::new().with(id, row.id).with(what, &row.what).with(who, &row.who).with(when, row.when.iso()).with(state, row.state).with(link, &row.link)
    }
}

pub(super) fn rows_json(company: &Company, rows: &[Row], page: u64, total: u64, next: Option<&str>) -> String {
    let names = Names::of(company);
    let [list, number, count, more, ..] = names.0;
    let rows = crate::decoys::list(rows.iter().map(|row| names.row(row).end()));
    Object::new().raw(list, &rows).with(number, page).with(count, total).with(more, next).end()
}

/// One record. `log` is what happened to it.
pub(super) fn row_json(company: &Company, row: &Row, log: &[String], others: [&str; 2]) -> String {
    let [before, after] = company.choose("json neighbours", [["previous", "next"], ["prev", "next"], ["older", "newer"], ["before", "after"], ["parent", "child"]]);
    let log_name = company.choose("json log", ["log", "events", "history", "output", "steps"]);
    Names::of(company).row(row).with(log_name, log).with(before, others[0]).with(after, others[1]).end()
}
