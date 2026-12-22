/// Interactive dashboard tabs rendered inside `haldir top`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveTab {
    #[default]
    Overview,
    Bans,
    Traps,
    Maze,
}

impl ActiveTab {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Bans, Self::Traps, Self::Maze];

    pub const fn index(self) -> usize {
        match self {
            Self::Overview => 0, Self::Bans => 1, Self::Traps => 2, Self::Maze => 3,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview", Self::Bans => "2 Active Bans",
            Self::Traps => "3 Traps & Canaries", Self::Maze => "4 Live Maze",
        }
    }

    /// Name used when the terminal is too narrow for [`Self::label`].
    pub(crate) const fn short_label(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview", Self::Bans => "2 Bans",
            Self::Traps => "3 Traps", Self::Maze => "4 Maze",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Bans, Self::Bans => Self::Traps,
            Self::Traps => Self::Maze, Self::Maze => Self::Overview,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::Maze, Self::Bans => Self::Overview,
            Self::Traps => Self::Bans, Self::Maze => Self::Traps,
        }
    }

    pub const fn from_digit(ch: char) -> Option<Self> {
        match ch {
            '1' => Some(Self::Overview), '2' => Some(Self::Bans),
            '3' => Some(Self::Traps), '4' => Some(Self::Maze), _ => None,
        }
    }
}
