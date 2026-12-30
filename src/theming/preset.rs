use crate::theming::color::{Color, parse_color};

pub struct Preset {
    // Only used by tests to identify which preset a lookup returned.
    #[allow(dead_code)]
    pub name: &'static str,
    pub primary: Color,
    pub on_primary: Color,
    pub secondary: Color,
}

pub const ALL: &[&str] = &["default", "midnight", "cyberpunk"];
pub(super) const DEFAULT_PRIMARY: &str = "#18181b";
pub(super) const DEFAULT_PRIMARY_DARK: &str = "#fafafa";

fn c(s: &str) -> Color {
    parse_color(s).expect("built-in preset colors are valid by construction")
}

pub fn lookup(name: &str) -> Preset {
    match name {
        "midnight" => Preset {
            name: "midnight",
            primary: c("#3b4a6b"),
            on_primary: c("#ffffff"),
            secondary: c("#8892b0"),
        },
        "cyberpunk" => Preset {
            name: "cyberpunk",
            primary: c("#ff2e97"),
            on_primary: c("#0a0a12"),
            secondary: c("#00f0ff"),
        },
        _ => Preset {
            name: "default",
            primary: c(DEFAULT_PRIMARY),
            on_primary: c("#fafafa"),
            secondary: c("#4f46e5"),
        },
    }
}
