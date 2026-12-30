use serde::{Deserialize, Serialize};

/// What the pages of [`super::CognitiveTarpit`] pretend to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MazeTemplate {
    #[default]
    Enterprise,
    Wordpress,
    #[serde(rename = "openapi", alias = "open_api")]
    OpenApi,
    Graphql,
    Admin,
}

impl MazeTemplate {
    /// Returns the canonical TOML/CLI identifier for this template.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "enterprise",
            Self::Wordpress => "wordpress",
            Self::OpenApi => "openapi",
            Self::Graphql => "graphql",
            Self::Admin => "admin",
        }
    }
}
