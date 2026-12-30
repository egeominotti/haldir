//! Tables as both databases know them.

pub(crate) type Cell = Option<String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A number that the database counts up by itself.
    Serial,
    Int,
    Long,
    /// `bigint(21) unsigned`, which MariaDB uses in its lists.
    Wide,
    Money,
    Flag,
    Time,
    Text,
    /// 0 for one without a limit.
    Varchar(u16),
    /// The value is `NULL` and has no type.
    Null,
    // These only PostgreSQL knows, the last one by its number.
    Name,
    Oid,
    Other(u32),
}

impl Kind {
    /// A number that is not exact, under its number in PostgreSQL.
    pub(crate) const DOUBLE: Self = Self::Other(701);

    pub(crate) fn is_number(self) -> bool {
        matches!(self, Self::Serial | Self::Int | Self::Long | Self::Wide | Self::Money | Self::Oid | Self::DOUBLE)
    }

    pub(crate) fn of_maria(text: &str) -> Self {
        let length = text.split(['(', ')', ',']).nth(1).and_then(|length| length.parse().ok()).unwrap_or(0);
        match text.split(['(', ' ']).next().unwrap_or_default() {
            "bigint" if text.ends_with("unsigned") => Self::Wide,
            "bigint" => Self::Long,
            "int" | "tinyint" => Self::Int,
            "decimal" => Self::Money,
            "datetime" => Self::Time,
            "varchar" | "char" => Self::Varchar(length),
            "enum" => Self::Varchar(1),
            _ => Self::Text,
        }
    }

    pub(crate) fn of_postgres(oid: u32, modifier: u16) -> Self {
        match oid {
            16 => Self::Flag,
            19 => Self::Name,
            20 => Self::Long,
            23 => Self::Int,
            25 => Self::Text,
            26 => Self::Oid,
            1043 => Self::Varchar(modifier.saturating_sub(4)),
            1184 => Self::Time,
            other => Self::Other(other),
        }
    }

    /// As MariaDB writes it in a definition.
    pub(crate) fn in_maria(self) -> String {
        match self {
            Self::Serial => "bigint(20) unsigned".to_owned(),
            Self::Long => "bigint(20)".to_owned(),
            Self::Wide => "bigint(21) unsigned".to_owned(),
            Self::Money => "decimal(10,2)".to_owned(),
            Self::Flag => "tinyint(1)".to_owned(),
            Self::Time => "datetime".to_owned(),
            Self::Varchar(length) => format!("varchar({length})"),
            Self::Text => "text".to_owned(),
            _ => "int(11)".to_owned(),
        }
    }

    /// As PostgreSQL writes it, without a length.
    pub(crate) fn in_postgres(self) -> &'static str {
        match self {
            Self::Serial | Self::Long | Self::Wide => "bigint",
            Self::Int => "integer",
            Self::Money => "numeric",
            Self::Flag => "boolean",
            Self::Time => "timestamp with time zone",
            Self::Varchar(_) => "character varying",
            Self::Name => "name",
            Self::Oid => "oid",
            Self::Null => "unknown",
            Self::Text | Self::Other(_) => "text",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Column {
    pub(crate) name: String,
    pub(crate) kind: Kind,
    pub(crate) nullable: bool,
    /// No two rows hold the same here.
    pub(crate) key: bool,
    pub(crate) default: Option<&'static str>,
    /// The real database has something here that Haldir does not have.
    pub(crate) known: bool,
}

impl Column {
    pub(crate) fn new(name: &str, kind: Kind) -> Self {
        Self { name: name.to_owned(), kind, nullable: false, key: false, default: None, known: true }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Table {
    pub(crate) schema: String,
    pub(crate) name: String,
    /// The number that PostgreSQL gave it.
    pub(crate) oid: u32,
    pub(crate) columns: Vec<Column>,
    pub(crate) rows: Vec<Vec<Cell>>,
    /// Tables whose columns are among those of this one, so that a join with them changes nothing.
    pub(crate) holds: &'static [&'static str],
    /// Keys of the visitor may stand in it.
    pub(crate) may_hold_keys: bool,
}

impl Table {
    /// Takes rows that name their cells. What none of them names is not known.
    pub(crate) fn fill(&mut self, rows: Vec<Vec<(&str, Cell)>>, known: &[&str]) {
        for column in &mut self.columns {
            column.known = known.contains(&column.name.as_str());
        }
        self.rows = rows.into_iter().map(|row| {
            self.columns.iter().map(|column| row.iter().find(|(name, _)| *name == column.name).and_then(|(_, cell)| cell.clone())).collect()
        }).collect();
    }
}

pub(crate) fn text(value: impl ToString) -> Cell {
    Some(value.to_string())
}
