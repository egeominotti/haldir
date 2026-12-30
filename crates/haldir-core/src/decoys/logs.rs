//! Log files in which an app wrote down more than it should have.

use super::Story;
use super::env::token_name;

/// Half a day of entries: seconds before the newest one.
fn times(story: &Story<'_>) -> [crate::Moment; 5] {
    let last = story.earlier("last entry", 1_800);
    let step = |what: &str, low: u64, high: u64| story.company.number(what, low, high);
    let gaps = [0, step("gap 1", 1, 40), step("gap 2", 60, 900), step("gap 3", 1_000, 9_000), step("gap 4", 10_000, 40_000)];
    gaps.map(|gap| last.before(gap))
}

/// What went wrong, in one of several apps.
fn incident(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let (bucket, db, cache) = (&company.bucket, company.fqdn(&company.db), company.fqdn(&company.cache));
    match company.number("incident", 0, 5) {
        0 => format!("upload to s3 bucket {bucket} refused (403) with key {} / {}", keys.aws_key_id, keys.aws_secret),
        1 => format!("token {} rejected by {}, using old one until rotation", keys.bearer, company.fqdn(&company.vault)),
        2 => format!("export to {bucket} timed out after 30s, credentials were {}:{}", keys.aws_key_id, keys.aws_secret),
        3 => format!("cannot reach {cache}:6379, falling back to database; {}={}", token_name(company), keys.bearer),
        _ => format!("Access denied for user {} on {db} with password {}, next try with token {}", company.db_user, story.password("database"), keys.bearer),
    }
}

fn job(story: &Story<'_>) -> &'static str {
    story.company.choose("job", ["SyncOrders", "SendInvoices", "ExportLedger", "RefreshCatalog", "ArchiveReports", "RotateTokens"])
}

pub(super) fn laravel(story: &Story<'_>) -> String {
    let ([last, retry, slow, started, night], job) = (times(story), job(story));
    let line = story.company.number("line", 30, 260);
    format!(
        "[{}] production.INFO: {job} started\n[{}] production.INFO: {job} finished in {} ms\n\
         [{}] production.WARNING: {job} took longer than {} s\n[{}] production.ERROR: {incident} {{\"exception\":\"[object] (RuntimeException(code: 0): \
         {incident} at /var/www/{service}/app/Jobs/{job}.php:{line})\n[stacktrace]\n#0 /var/www/{service}/vendor/laravel/framework/src/Illuminate/Container/BoundMethod.php(36): \
         App\\\\Jobs\\\\{job}->handle()\n#1 {{main}}\n\"}} \n[{}] production.INFO: {job} released back onto the queue\n",
        night.sql(), started.sql(), story.company.number("took", 400, 9_000), slow.sql(), story.company.number("limit", 20, 90), retry.sql(), last.sql(),
        incident = incident(story), service = story.company.service,
    )
}

pub(super) fn wordpress(story: &Story<'_>) -> String {
    let [last, retry, slow, started, night] = times(story).map(|time| format!("[{} UTC]", time.php()));
    let company = story.company;
    let plugin = company.choose("own plugin", ["-sync", "-tools", "-core", "-connector"]);
    let file = format!("/var/www/html/wp-content/plugins/{}{plugin}/includes/class-{}.php", company.name, company.service);
    let line = company.number("line", 30, 260);
    format!(
        "{night} PHP Deprecated:  Creation of dynamic property {title}_Client::$last_error is deprecated in {file} on line {early}\n\
         {started} PHP Warning:  Undefined array key \"{key}\" in {file} on line {line}\n{slow} PHP Warning:  Undefined array key \"{key}\" in {file} on line {line}\n\
         {retry} {incident}\n{last} PHP Warning:  Undefined array key \"{key}\" in {file} on line {line}\n",
        title = company.title(), early = line / 2 + 4, key = company.choose("array key", ["sku", "customer_id", "total", "currency", "status"]),
        incident = incident(story),
    )
}

pub(super) fn spring(story: &Story<'_>) -> String {
    let ([last, retry, slow, started, _], company) = (times(story), story.company);
    let pid = company.number("pid", 1, 4_000);
    let stamp = |time: crate::Moment, what: &str| format!("{}T{}.{:03}Z", time.day(), time.time(), company.number(what, 0, 1_000));
    let class = company.choose("class", ["ArchiveClient", "TokenRefresher", "ExportService", "StorageGateway"]);
    let package = format!("{}.{}", company.name.get(..1).unwrap_or("a"), company.service);
    let line = |time: String, level: &str, thread: &str, class: &str, text: &str| format!("{time} {level:>5} {pid} --- [{}] [{thread:>15}] {class:<40} : {text}\n", company.service);
    [
        line(stamp(started, "ms 1"), "INFO", "main", "o.s.b.w.embedded.tomcat.TomcatWebServer", "Tomcat started on port 8080 (http) with context path '/'"),
        line(stamp(slow, "ms 2"), "INFO", "nio-8080-exec-1", "o.s.web.servlet.DispatcherServlet", "Completed initialization in 1 ms"),
        line(stamp(retry, "ms 3"), "WARN", "scheduling-1", &format!("c.{package}.{class}"), &incident(story)),
        line(stamp(last, "ms 4"), "INFO", "scheduling-1", &format!("c.{package}.{class}"), &format!("{} rescheduled", job(story))),
    ].concat()
}

pub(super) fn service(story: &Story<'_>) -> String {
    let ([last, retry, slow, started, night], company, job) = (times(story), story.company, job(story));
    let incident = incident(story);
    let line = |time: crate::Moment, level: &str, text: &str| match company.number("log layout", 0, 4) {
        0 => format!("{} {level:<5} [{}] {text}\n", time.iso(), company.service),
        1 => super::Object::new().with("ts", time.iso()).with("level", level.to_ascii_lowercase()).with("app", company.service).with("msg", text).end() + "\n",
        2 => format!("{} {} {}[{}]: {level}: {text}\n", time.syslog(), company.app.name, company.service, company.number("pid", 300, 4_000)),
        _ => format!("[{}] {level} {text}\n", time.sql()),
    };
    [
        line(night, "INFO", &format!("{job} started")), line(started, "INFO", &format!("{job} done, {} rows", company.number("rows", 90, 9_000))),
        line(slow, "WARN", &format!("pool at {} connections", company.number("pool", 12, 60))), line(retry, "ERROR", &incident), line(last, "INFO", &format!("{job} rescheduled")),
    ].concat()
}
