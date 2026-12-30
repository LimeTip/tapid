use serde::{Deserialize, Serialize};

/// How a policy rule acts. Every rule takes one of these, so projects read the
/// same three words in every section of the checked-in policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    /// A violation rejects the operation before any project state changes.
    Enforce,
    /// A violation is reported and the operation continues.
    Warn,
    /// The rule is not evaluated and does not appear in reports as run.
    Off,
}

impl RuleMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }

    /// The stricter of two modes: `Enforce` over `Warn` over `Off`.
    pub fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Enforce, _) | (_, Self::Enforce) => Self::Enforce,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            _ => Self::Off,
        }
    }
}
