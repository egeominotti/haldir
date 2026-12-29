//! The words that hold an SQL expression together.

use crate::waf::xss_shell_lexer::eq_ci;

pub(super) const LOGIC: &[&[u8]] = &[b"or", b"and", b"xor"];

/// Words of SQL that stand between operands, or in front of or behind one, and in texts as well.
pub(super) const JOINTS: &[&[u8]] = &[
    b"is", b"not", b"like", b"in", b"between", b"match", b"mod", b"as", b"at", b"from", b"by", b"of", b"to", b"for", b"with", b"where", b"on",
    b"all", b"any", b"some", b"row", b"rows", b"first", b"next", b"limit", b"offset", b"order", b"group", b"having",
    b"when", b"then", b"else", b"case", b"date", b"time", b"zone", b"interval", b"escape", b"distinct", b"sounds", b"similar", b"binary",
    b"exists", b"values", b"table", b"union", b"update", b"lock", b"share", b"mode", b"procedure", b"window", b"fetch", b"member",
    b"both", b"leading", b"trailing", b"into", b"using", b"array", b"boolean", b"join", b"extract",
];

/// The same, but no word of a text.
pub(super) const CODE_JOINTS: &[&[u8]] = &[
    b"glob", b"regexp", b"rlike", b"ilike", b"collate", b"div", b"select", b"timestamp", b"overlaps", b"symmetric", b"bool",
];

/// Words behind an operand that need nothing behind them.
pub(super) const ENDINGS: &[&[u8]] = &[b"isnull", b"notnull", b"nocase", b"normalized", b"rollup", b"end"];

/// The same, which texts have as well.
pub(super) const UNITS: &[&[u8]] = &[b"only", b"asc", b"desc", b"second", b"minute", b"hour", b"day", b"week", b"month", b"year"];

pub(super) const CONSTANTS: &[&[u8]] = &[
    b"true", b"false", b"unknown", b"rowid", b"_rowid_", b"oid", b"ctid", b"sysdate", b"current_date", b"current_time", b"current_timestamp",
    b"current_user", b"session_user",
];

/// Functions that need no listing for `x' or`, where any call counts, but behind a number: `1 or item(s)` is text.
pub(super) const FUNCTIONS: &[&[u8]] = &[
    b"abs", b"cast", b"coalesce", b"unicode", b"random", b"rand", b"round", b"sign", b"max", b"min", b"lower", b"upper", b"now", b"typeof", b"nullif",
    b"iif", b"likely", b"quote", b"sqlite_version", b"json_valid", b"strcmp", b"elt", b"field", b"find_in_set", b"conv", b"crc32",
    b"md5", b"bit_count", b"connection_id", b"current_user", b"curdate", b"pi", b"chr", b"starts_with", b"trim", b"position", b"octet_length",
    b"pg_sleep", b"has_table_privilege", b"current_setting", b"to_char", b"instr", b"lcase", b"ucase", b"ltrim", b"rtrim", b"replace", b"reverse",
    b"sha1", b"soundex", b"space", b"repeat", b"sum", b"avg", b"total", b"changes", b"least", b"greatest", b"int4", b"int4range", b"row_count",
];

/// Of [`JOINTS`], those that are functions as well.
pub(super) const JOINT_FUNCTIONS: &[&[u8]] = &[b"exists", b"values", b"any", b"mod", b"interval", b"like", b"date", b"time", b"extract"];

/// These begin something, so no operand stands directly in front.
pub(super) const STARTS: &[&[u8]] = &[b"select", b"array", b"exists", b"case", b"interval", b"values", b"bool"];

/// Of [`JOINTS`], those that may stand behind a logical operator. `2 or to` and `10 or order by phone` are text.
pub(super) const OPENERS: &[&[u8]] = &[
    b"not", b"binary", b"case", b"exists", b"interval", b"date", b"time", b"timestamp", b"bool", b"row", b"array", b"values",
    b"extract", b"match", b"mod", b"like", b"glob",
];

/// Of [`JOINTS`], those that may stand at the end: `limit all`, `for update`, `lock in share mode`.
pub(super) const LAST: &[&[u8]] = &[b"all", b"update", b"share", b"mode"];

pub(super) fn is_one_of(word: &[u8], names: &[&[u8]]) -> bool { names.iter().any(|name| eq_ci(word, name)) }

pub(super) fn has_wildcard(text: &[u8]) -> bool { text.iter().any(|b| matches!(b, b'%' | b'_')) }
