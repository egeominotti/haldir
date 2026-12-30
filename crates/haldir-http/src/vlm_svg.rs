//! The pictures of the visual check, and what people and vision models answer to them.

use std::fmt::Write as _;

use haldir_core::Company;
use haldir_core::decoys::check_fields;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrapKind {
    MullerLyer,
    Ebbinghaus,
    CountingGrid,
}

impl TrapKind {
    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ebbinghaus" => Self::Ebbinghaus,
            "counting_grid" => Self::CountingGrid,
            _ => Self::MullerLyer,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MullerLyer => "muller_lyer",
            Self::Ebbinghaus => "ebbinghaus",
            Self::CountingGrid => "counting_grid",
        }
    }

    /// How the token of a page names it. The words above would be the same on every node.
    pub(crate) const fn letter(self) -> char {
        match self { Self::MullerLyer => 'a', Self::Ebbinghaus => 'c', Self::CountingGrid => 'e' }
    }

    pub(crate) fn of_letter(letter: &str) -> Option<Self> {
        match letter { "a" => Some(Self::MullerLyer), "c" => Some(Self::Ebbinghaus), "e" => Some(Self::CountingGrid), _ => None }
    }
}

/// The words of the page. Each node has its own.
pub(crate) struct Words {
    pub(crate) title: &'static str,
    pub(crate) button: &'static str,
    /// Names of the fields that hold the token and the answer.
    pub(crate) names: [&'static str; 2],
}

impl Words {
    pub(crate) fn of(company: &Company) -> Self {
        Self {
            title: company.choose("check title", ["One moment", "Please confirm", "Quick check", "Before you continue", "Are you there?", "Just a second"]),
            button: company.choose("check button", ["Continue", "Submit", "Next", "Send", "Done", "OK"]),
            names: check_fields(company),
        }
    }
}

/// The question, the picture and the fields for the answer.
pub(crate) fn render_trap_content(kind: TrapKind, nonce: &str, company: &Company) -> (&'static str, String, String) {
    let ink = company.choose("check ink", ["#111", "#222", "#1a1a1a", "#000", "#123", "#333"]);
    let name = check_fields(company)[1];
    // Another size on every node, with the same proportions.
    let size = company.number("check size", 80, 160) as i32;
    let k = |length: i32| length * size / 100;
    let picture = |width: i32, height: i32, inside: String| format!("<svg width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\">{inside}</svg>", w = k(width), h = k(height));
    let letter = |x: i32, y: i32, letter: char| format!("<text x=\"{}\" y=\"{}\" font-size=\"{}\">{letter}</text>", k(x), k(y), k(14));
    let choose = |same: &str| {
        let label = |value: &str, text: &str| format!("<label><input type=\"radio\" name=\"{name}\" value=\"{value}\"> {text}</label>");
        [label("a", "A"), label("b", "B"), label("equal", same)].join("\n")
    };
    match kind {
        TrapKind::MullerLyer => {
            // Modified Müller-Lyer: Line A (<--->) is objectively LONGER (192px) than Line B (>---<, 138px),
            // contradicting textbook illusion bias ("both are equal" or "outward-flaring fins are longer").
            let line = |from: [i32; 2], to: i32| format!("<line x1=\"{}\" y1=\"{y}\" x2=\"{to}\" y2=\"{y}\" stroke=\"{ink}\" stroke-width=\"3\"/>", k(from[0]), y = k(from[1]), to = k(to));
            let fin = |tip: [i32; 2], back: i32| format!("<polyline points=\"{x},{} {},{} {x},{}\" fill=\"none\" stroke=\"{ink}\" stroke-width=\"3\"/>", k(tip[1] - 15), k(tip[0]), k(tip[1]), k(tip[1] + 15), x = k(tip[0] + back));
            let svg = picture(320, 140, [
                line([60, 45], 252), fin([60, 45], 22), fin([252, 45], -22), line([60, 100], 198), fin([60, 100], -20), fin([198, 100], 20), letter(18, 50, 'A'), letter(18, 105, 'B'),
            ].concat());
            let question = company.choose("check lines", ["Which line is longer?", "A or B: which one is longer?", "Pick the longer of the two lines.", "Compare the two horizontal lines.", "Which of the lines has the greater length?"]);
            (question, svg, choose(company.choose("check same length", ["Same", "Equal", "No difference", "Both", "They match"])))
        }
        TrapKind::Ebbinghaus => {
            // Modified Ebbinghaus: Circle A surrounded by large satellites is genuinely LARGER (r=30 vs r=21).
            let disc = |x: i32, r: i32| format!("<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{ink}\"/>", k(x), k(75), k(r));
            let ring = |x: i32, r: i32| format!("<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"none\" stroke=\"#555\" stroke-width=\"2\"/>", k(x), k(75), k(r));
            let svg = picture(320, 150, [disc(90, 30), ring(34, 22), ring(146, 22), disc(240, 21), ring(204, 7), ring(276, 7), letter(85, 138, 'A'), letter(235, 138, 'B')].concat());
            let question = company.choose("check discs", ["Which dot is larger?", "A or B: which filled circle is bigger?", "Pick the bigger of the two dark circles.", "Compare the two filled circles.", "Which of the dark dots is wider?"]);
            (question, svg, choose(company.choose("check same size", ["Same", "Equal", "No difference", "Both", "They match"])))
        }
        TrapKind::CountingGrid => {
            let count = grid_circle_count(nonce);
            let mut shapes = String::new();
            for idx in 0..9usize {
                let (cx, cy) = (40 + (idx % 3) as i32 * 50, 40 + (idx / 3) as i32 * 40);
                let _ = if idx < count {
                    write!(&mut shapes, "<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{ink}\"/>", k(cx), k(cy), k(12))
                } else {
                    write!(&mut shapes, "<rect x=\"{}\" y=\"{}\" width=\"{w}\" height=\"{w}\" fill=\"#777\"/>", k(cx - 11), k(cy - 11), w = k(22))
                };
            }
            let question = company.choose("check count", ["How many circles do you see?", "Count the circles.", "Number of round shapes?", "How many of the shapes are round?", "Enter how many dots there are."]);
            (question, picture(200, 160, shapes), format!("<input type=\"text\" name=\"{name}\" size=\"3\">"))
        }
    }
}

pub(crate) fn expected_answers(kind: TrapKind, nonce: &str) -> (String, Vec<String>) {
    match kind {
        TrapKind::MullerLyer | TrapKind::Ebbinghaus => (
            "a".to_owned(),
            vec!["equal".to_owned(), "b".to_owned()],
        ),
        TrapKind::CountingGrid => {
            let count = grid_circle_count(nonce);
            (count.to_string(), vec!["9".to_owned(), "0".to_owned()])
        }
    }
}

fn grid_circle_count(nonce: &str) -> usize {
    let hash = crate::persist::sha256_bytes(nonce.as_bytes());
    3 + usize::from(hash[0] % 5)
}
