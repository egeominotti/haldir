//! A WordPress with a long history: its front pages, the list and the editor of the administration, and the posts of the REST API.
//! All of them talk about the same posts.

use crate::decoys::{Object, author_id, list, rest_headers};
use crate::{Company, Moment};

use super::maze::{Asked, Rendered, html_escape};
use super::shelf::Shelf;

struct Blog<'a> {
    shelf: Shelf<'a>,
    asked: &'a Asked<'a>,
    site: String,
    version: &'static str,
}

struct Post { id: u64, title: String, slug: String, at: Moment, status: &'static str, author: usize, text: [String; 2] }

/// `December 3, 2026`
fn long_date(at: Moment) -> String {
    const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let day = at.day();
    let part = |n: usize| day.split('-').nth(n).and_then(|part| part.parse::<usize>().ok()).unwrap_or(1);
    format!("{} {}, {}", MONTHS[(part(1) + 11) % 12], part(2), part(0))
}

pub(super) fn page(company: &Company, asked: &Asked<'_>) -> Rendered {
    let host = asked.origin.split("://").nth(1).unwrap_or_default().split([':', '/']).next().unwrap_or_default();
    let named = host.contains('.') && host.bytes().any(|b| b.is_ascii_alphabetic());
    let site = if named { host.trim_start_matches("www.").to_owned() } else { company.title() };
    let version = company.choose("wordpress version", ["6.8.3", "6.7.2", "6.8.1", "6.6.2", "6.7.1", "6.8.2"]);
    let blog = Blog { shelf: Shelf::of(company, "posts", asked.now_ms), asked, site, version };
    let path = asked.path.trim_end_matches('/');
    if asked.json || path.starts_with("/wp-json") { return blog.rest(path); }
    if path.starts_with("/wp-admin") || path.ends_with(".php") {
        return match asked.number(&["post"]).and_then(|id| blog.shelf.record(id)) { Some(record) => blog.editor(record), None => blog.posts() };
    }
    blog.front(path)
}

impl Blog<'_> {
    fn post(&self, record: u64) -> Post {
        let (company, shelf) = (self.shelf.company, &self.shelf);
        let topics = company.choose("post topics", [
            ["Opening hours", "New arrivals", "Team", "Delivery", "Holiday", "Workshop"], ["Summer", "Our story", "Behind the scenes", "Season", "Local news", "Suppliers"],
            ["Maintenance", "Service update", "Price list", "Open day", "Careers", "Partners"], ["Guide", "Checklist", "Interview", "Review", "Recipes", "Travel"],
            ["Newsletter", "Event", "Gallery", "Results", "Meeting notes", "Community"], ["Questions", "Tips", "Case study", "Anniversary", "Press", "Winter"],
        ]);
        let forms = company.choose("post forms", [["{t} in {m}", "{t}: what is new", "More about {t}"], ["{t} {y}", "{t}, part {n}", "{t} for {m}"], ["{m}: {t}", "{t} at a glance", "{t} (update)"], ["{t} no. {n}", "{t} explained", "A look at {t}"], ["{t} – {m} {y}", "{t} again", "Notes on {t}"]]);
        let at = shelf.made(record);
        let date = long_date(at);
        let (month, year) = (date.split(' ').next().unwrap_or("May"), date.rsplit(' ').next().unwrap_or("2026"));
        let title = shelf.choose(record, "form", forms).replace("{t}", shelf.choose(record, "topic", topics)).replace("{m}", month).replace("{y}", year).replace("{n}", &(record % 40 + 2).to_string());
        let slug: Vec<String> = title.to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).map(str::to_owned).collect();
        let first = company.choose("post start", [
            ["We have changed a few things.", "Thank you for all your questions.", "Here is what happened lately."], ["It has been a busy month.", "A short note for our regulars.", "Some of you have asked already."],
            ["Good news from {s}.", "As promised, the details.", "Mark the date."], ["This took longer than planned.", "We tried something new.", "The short version first."],
            ["Please read this before you order.", "What changes and what stays.", "From the {s} desk."],
        ]);
        let then = company.choose("post middle", [
            ["Write to {p} if anything is unclear.", "Photos follow next week.", "The old page stays online for now."], ["{p} has collected the answers.", "There is more to come soon.", "Nothing changes for existing customers."],
            ["Ask for {p} at the counter.", "We will keep this page up to date.", "All times are local."], ["{p} wrote it all down.", "Comments are open.", "See also last month."],
            ["Thanks to {p} for the pictures.", "The list is not complete yet.", "Until then, take care."],
        ]);
        let text = [("start", first), ("middle", then)].map(|(what, options)| shelf.choose(record, what, options).replace("{s}", company.service).replace("{p}", company.people[1].first));
        let status = if record < shelf.total && shelf.number(record, "status", 0, 11) > 0 { "publish" } else { "draft" };
        Post { id: shelf.id(record), title, slug: slug.join("-"), at, status, author: 1 + shelf.number(record, "author", 0, 2) as usize % 2, text }
    }

    /// WordPress calls this the permalink structure. All of these are common.
    fn link(&self, post: &Post) -> String {
        match self.shelf.company.number("permalinks", 0, 3) {
            0 => format!("/archives/{}", post.id),
            1 => format!("/{}/{}/", post.id, post.slug),
            _ => format!("/blog/{}/{}/", post.id, post.slug),
        }
    }

    fn admin(&self, title: &str, screen: &str, inside: &str) -> String {
        let (site, version) = (html_escape(&self.site), self.version);
        let branch = version.rsplit_once('.').map_or(version, |(branch, _)| branch).replace('.', "-");
        format!(
            "<!DOCTYPE html>\n<html class=\"wp-toolbar\" lang=\"en-US\">\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\" />\n<title>{title} &lsaquo; {site} &#8212; WordPress</title>\n</head>\n\
<body class=\"wp-admin wp-core-ui no-js {screen} auto-fold admin-bar post-type-post branch-{branch} version-{} admin-color-fresh locale-en-us no-customize-support svg\">\n<div id=\"wpwrap\">\n\
<div id=\"adminmenumain\" role=\"navigation\" aria-label=\"Main menu\"><ul id=\"adminmenu\"><li id=\"menu-dashboard\"><a href=\"/wp-admin/index.php\">Dashboard</a></li><li id=\"menu-posts\"><a href=\"/wp-admin/edit.php\">Posts</a></li></ul></div>\n\
<div id=\"wpcontent\"><div id=\"wpbody\" role=\"main\"><div id=\"wpbody-content\"><div class=\"wrap\">\n{inside}</div></div></div></div>\n<div id=\"wpfooter\" role=\"contentinfo\"><p id=\"footer-upgrade\" class=\"alignright\">Version {version}</p></div>\n</div>\n</body>\n</html>\n",
            version.replace('.', "-"),
        )
    }

    fn posts(&self) -> Rendered {
        let (company, leaf) = (self.shelf.company, self.shelf.leaf(self.asked.number(&["paged"]).unwrap_or(1), 8));
        let (mut rows, mut links) = (String::new(), Vec::new());
        for record in leaf.records {
            let post = self.post(record);
            let (edit, title, at) = (format!("/wp-admin/post.php?post={}&action=edit", post.id), html_escape(&post.title), post.at.sql().replace('-', "/"));
            let draft = if post.status == "draft" { " &#8212; <span class='post-state'>Draft</span>" } else { "" };
            let said = if post.status == "draft" { "Last Modified" } else { "Published" };
            rows.push_str(&format!(
                "<tr id=\"post-{id}\" class=\"iedit author-other level-0 post-{id} type-post status-{} format-standard hentry\"><td class=\"title column-title has-row-actions column-primary page-title\" data-colname=\"Title\"><strong><a class=\"row-title\" href=\"{}\" aria-label=\"&#8220;{title}&#8221; (Edit)\">{title}</a>{draft}</strong></td><td class='author column-author' data-colname=\"Author\">{}</td><td class='date column-date' data-colname=\"Date\">{said}<br />{} at {}</td></tr>\n",
                post.status, html_escape(&edit), company.people[post.author].login, at.get(..10).unwrap_or_default(), at.get(11..16).unwrap_or_default(), id = post.id,
            ));
            links.push(edit);
        }
        let mut pager = String::new();
        if leaf.page < leaf.last {
            let next = format!("/wp-admin/edit.php?paged={}", leaf.page + 1);
            pager = format!("<a class='next-page button' href='{next}'><span class='screen-reader-text'>Next page</span><span aria-hidden='true'>&rsaquo;</span></a>");
            links.push(next);
        }
        let inside = format!(
            "<h1 class=\"wp-heading-inline\">Posts</h1>\n<a href=\"/wp-admin/post-new.php\" class=\"page-title-action\">Add New Post</a>\n<hr class=\"wp-header-end\">\n<div class='tablenav-pages'><span class=\"displaying-num\">{} items</span>\n<span class='pagination-links'><span class=\"paging-input\">{} of <span class='total-pages'>{}</span></span>{pager}</span></div>\n\
<table class=\"wp-list-table widefat fixed striped table-view-list posts\"><thead><tr><th scope=\"col\" id='title' class='manage-column column-title column-primary'>Title</th><th scope=\"col\" id='author' class='manage-column column-author'>Author</th><th scope=\"col\" id='date' class='manage-column column-date'>Date</th></tr></thead>\n<tbody id=\"the-list\">\n{rows}</tbody></table>\n",
            self.shelf.total, leaf.page, leaf.last,
        );
        Rendered::new(false, self.admin("Posts", "edit-php", &inside), links)
    }

    fn editor(&self, record: u64) -> Rendered {
        let post = self.post(record);
        let links: Vec<String> = self.shelf.neighbours(record).iter().map(|record| format!("/wp-admin/post.php?post={}&action=edit", self.shelf.id(*record))).chain([self.link(&post), "/wp-admin/edit.php".to_owned()]).collect();
        let inside = format!(
            "<h1 class=\"wp-heading-inline\">Edit Post</h1>\n<form name=\"post\" action=\"post.php\" method=\"post\" id=\"post\">\n<input type='hidden' id='post_ID' name='post_ID' value='{}' />\n<input type=\"hidden\" id=\"original_post_status\" name=\"original_post_status\" value=\"{}\" />\n\
<div id=\"titlewrap\"><input type=\"text\" name=\"post_title\" size=\"30\" value=\"{}\" id=\"title\" spellcheck=\"true\" autocomplete=\"off\" /></div>\n<strong>Permalink:</strong> <span id=\"sample-permalink\"><a href=\"{}\">{}{}</a></span>\n\
<textarea class=\"wp-editor-area\" rows=\"20\" autocomplete=\"off\" cols=\"40\" name=\"content\" id=\"content\">{}\n\n{}</textarea>\n<p class=\"post-attributes\"><a href=\"{}\" rel=\"prev\">#{}</a></p>\n</form>\n",
            post.id, post.status, html_escape(&post.title), links[2], self.asked.origin, links[2], html_escape(&post.text[0]), html_escape(&post.text[1]), html_escape(&links[0]), self.shelf.id(self.shelf.neighbours(record)[0]),
        );
        Rendered::new(false, self.admin(&format!("Edit Post &#8220;{}&#8221;", html_escape(&post.title)), "post-php", &inside), links)
    }

    fn front(&self, path: &str) -> Rendered {
        let (origin, site) = (self.asked.origin, html_escape(&self.site));
        let shown = path.split('/').find_map(|part| part.parse().ok()).and_then(|id| self.shelf.record(id)).filter(|_| !path.starts_with("/page/"));
        let entry = |post: &Post, tag: &str| {
            let link = self.link(post);
            let title = format!("<{tag} class=\"wp-block-post-title\"><a href=\"{link}\" target=\"_self\" >{}</a></{tag}>", html_escape(&post.title));
            format!("{title}\n<div class=\"wp-block-post-date\"><time datetime=\"{}+00:00\">{}</time></div>\n", post.at.iso().trim_end_matches('Z'), long_date(post.at))
        };
        let (title, body_class, inside, links) = if let Some(record) = shown {
            let post = self.post(record);
            let others = self.shelf.neighbours(record).map(|record| self.post(record));
            let text: String = post.text.iter().map(|text| format!("<p>{}</p>\n", html_escape(text))).collect();
            let near: String = others.iter().map(|other| format!("<div class=\"post-navigation-link wp-block-post-navigation-link\"><a href=\"{}\" rel=\"prev\">{}</a></div>\n", self.link(other), html_escape(&other.title))).collect();
            let inside = format!("{}<div class=\"entry-content wp-block-post-content is-layout-constrained\">\n{text}</div>\n{near}", entry(&post, "h1"));
            (format!("{} &#8211; {site}", html_escape(&post.title)), format!("post-template-default single single-post postid-{} single-format-standard", post.id), inside, others.iter().map(|other| self.link(other)).chain(["/".to_owned()]).collect::<Vec<_>>())
        } else {
            let asked = path.strip_prefix("/page/").and_then(|page| page.parse().ok()).or_else(|| self.asked.number(&["paged"])).unwrap_or(1);
            let leaf = self.shelf.leaf(asked, 6);
            let posts: Vec<Post> = leaf.records.iter().map(|record| self.post(*record)).filter(|post| post.status == "publish").collect();
            let items: String = posts.iter().map(|post| format!("<li class=\"wp-block-post post-{id} post type-post status-publish format-standard hentry\">\n{}</li>\n", entry(post, "h2"), id = post.id)).collect();
            let older = format!("/page/{}/", (leaf.page + 1).min(leaf.last));
            let inside = format!("<ul class=\"wp-block-post-template is-layout-flow wp-block-post-template-is-layout-flow\">\n{items}</ul>\n<nav class=\"wp-block-query-pagination\" aria-label=\"Pagination\"><a href=\"{older}\" class=\"wp-block-query-pagination-next\">Next Page</a></nav>\n");
            (site.clone(), "home blog".to_owned(), inside, posts.iter().map(|post| self.link(post)).chain([older]).collect())
        };
        let body = format!(
            "<!DOCTYPE html>\n<html lang=\"en-US\">\n<head>\n\t<meta charset=\"UTF-8\" />\n\t<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n<title>{title}</title>\n\
<link rel=\"alternate\" type=\"application/rss+xml\" title=\"{site} &raquo; Feed\" href=\"{origin}/feed/\" />\n<link rel=\"https://api.w.org/\" href=\"{origin}/wp-json/\" />\n\
<link rel=\"EditURI\" type=\"application/rsd+xml\" title=\"RSD\" href=\"{origin}/xmlrpc.php?rsd\" />\n<meta name=\"generator\" content=\"WordPress {}\" />\n</head>\n\
<body class=\"{body_class} wp-embed-responsive\">\n<div class=\"wp-site-blocks\"><header class=\"wp-block-template-part\"><p class=\"wp-block-site-title\"><a href=\"{origin}/\" target=\"_self\" rel=\"home\">{site}</a></p></header>\n<main class=\"wp-block-group is-layout-flow\">\n{inside}</main></div>\n</body>\n</html>\n",
            self.version,
        );
        let api = rest_headers(origin, 0, 0).into_iter().filter(|(name, _)| *name == "link").collect();
        Rendered { headers: api, ..Rendered::new(false, body, links) }
    }

    fn rest(&self, path: &str) -> Rendered {
        let origin = self.asked.origin;
        let all = format!("{origin}/wp-json/wp/v2/posts");
        let company = self.shelf.company;
        // The posts name each other, as they do on a site that is kept up.
        let near = |id: u64| self.post(self.shelf.neighbours(self.shelf.record(id).unwrap_or(1))[0]);
        let whole = |post: &Post| {
            let older = near(post.id);
            let see = format!("<a href=\"{origin}{}\">{}</a>", self.link(&older), html_escape(&older.title));
            let (author, link) = (author_id(company, post.author), format!("{origin}{}", self.link(post)));
            let (at, own) = (post.at.iso().trim_end_matches('Z').to_owned(), format!("{all}/{}", post.id));
            let text = |text: &str| Object::new().with("rendered", text);
            let to = |href: &str| list([Object::new().with("href", href).end()]);
            let links = Object::new().raw("self", &to(&own)).raw("collection", &to(&all)).raw("about", &to(&format!("{origin}/wp-json/wp/v2/types/post")))
                .raw("author", &list([Object::new().with("embeddable", true).with("href", format!("{origin}/wp-json/wp/v2/users/{author}")).end()])).end();
            Object::new().with("id", post.id).with("date", &at).with("date_gmt", &at).raw("guid", &text(&format!("{origin}/?p={}", post.id)).end()).with("modified", &at).with("modified_gmt", &at)
                .with("slug", &post.slug).with("status", "publish").with("type", "post").with("link", link).raw("title", &text(&post.title).end())
                .raw("content", &text(&format!("\n<p>{}</p>\n\n\n\n<p>{} {see}</p>\n", post.text[0], post.text[1])).with("protected", false).end())
                .raw("excerpt", &text(&format!("<p>{} {}</p>\n", post.text[0], post.text[1])).with("protected", false).end())
                .with("author", author).with("featured_media", 0).with("comment_status", "open").with("ping_status", "open").with("sticky", false).with("template", "").with("format", "standard")
                .raw("meta", "{\"footnotes\":\"\"}").raw("categories", "[1]").raw("tags", "[]").raw("_links", &links).end()
        };
        let part = |post: &Post| format!("/wp-json/wp/v2/posts/{}", post.id);
        let named: Option<u64> = path.split('/').find_map(|id| id.parse().ok());
        let one = named.and_then(|id| self.shelf.record(id));
        let single = || rest_headers(origin, 0, 0).into_iter().filter(|(name, _)| !name.starts_with("x-wp-")).collect();
        // PHP writes every slash with a backslash in front.
        let (body, links, headers) = if let Some(record) = one {
            let post = self.post(record);
            (whole(&post), vec![self.link(&near(post.id)), "/wp-json/wp/v2/posts".to_owned()], single())
        } else if let Some(at) = (1..3).find(|at| path.contains("/users/") && named == Some(author_id(company, *at))) {
            let person = &company.people[at];
            let user = Object::new().with("id", named).with("name", person.full_name()).with("url", "").with("description", "").with("link", format!("{origin}/author/{}/", person.login)).with("slug", &person.login).raw("meta", "[]");
            (user.end(), vec!["/wp-json/wp/v2/posts".to_owned()], single())
        } else {
            let size = self.asked.number(&["per_page"]).unwrap_or(10).clamp(1, 10);
            let leaf = self.shelf.leaf(self.asked.number(&["page"]).unwrap_or(1), size);
            let posts: Vec<Post> = leaf.records.iter().map(|record| self.post(*record)).collect();
            let mut headers = rest_headers(origin, self.shelf.total, leaf.last);
            let mut links: Vec<String> = posts.iter().map(part).collect();
            if leaf.page < leaf.last {
                headers.push(("link", format!("<{all}?page={}>; rel=\"next\"", leaf.page + 1)));
                links.push(format!("/wp-json/wp/v2/posts?page={}", leaf.page + 1));
            }
            (list(posts.iter().map(whole)), links, headers)
        };
        Rendered { headers, content_type: "application/json; charset=UTF-8", ..Rendered::new(true, body.replace('/', "\\/"), links) }
    }
}
