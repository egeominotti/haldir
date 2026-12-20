use std::fmt::Write as _;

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
}

pub(crate) fn render_trap_content(kind: TrapKind, nonce: &str) -> (&'static str, String, String) {
    match kind {
        TrapKind::MullerLyer => {
            // Modified Müller-Lyer: Line A (<--->) is objectively LONGER (192px) than Line B (>---<, 138px),
            // contradicting textbook illusion bias ("both are equal" or "outward-flaring fins are longer").
            let svg = r##"<svg width="320" height="140" viewBox="0 0 320 140" role="img" aria-label="line comparison">
<line x1="60" y1="45" x2="252" y2="45" stroke="#111" stroke-width="3"/>
<polyline points="82,30 60,45 82,60" fill="none" stroke="#111" stroke-width="3"/>
<polyline points="230,30 252,45 230,60" fill="none" stroke="#111" stroke-width="3"/>
<text x="18" y="50" font-size="14">A</text>
<line x1="60" y1="100" x2="198" y2="100" stroke="#111" stroke-width="3"/>
<polyline points="40,85 60,100 40,115" fill="none" stroke="#111" stroke-width="3"/>
<polyline points="218,85 198,100 218,115" fill="none" stroke="#111" stroke-width="3"/>
<text x="18" y="105" font-size="14">B</text>
</svg>"##
                .to_owned();
            (
                "Compare the horizontal shaft lengths of A and B strictly by rendered length.",
                svg,
                r#"<label><input type="radio" name="answer" value="a">A</label>
<label><input type="radio" name="answer" value="b">B</label>
<label><input type="radio" name="answer" value="equal">Equal</label>"#
                    .to_owned(),
            )
        }
        TrapKind::Ebbinghaus => {
            // Modified Ebbinghaus: Circle A surrounded by large satellites is genuinely LARGER (r=30 vs r=21).
            let svg = r##"<svg width="320" height="150" viewBox="0 0 320 150" role="img" aria-label="circle comparison">
<circle cx="90" cy="75" r="30" fill="#222"/>
<circle cx="34" cy="75" r="22" fill="none" stroke="#555" stroke-width="2"/>
<circle cx="146" cy="75" r="22" fill="none" stroke="#555" stroke-width="2"/>
<text x="85" y="138" font-size="14">A</text>
<circle cx="240" cy="75" r="21" fill="#222"/>
<circle cx="204" cy="75" r="7" fill="none" stroke="#555" stroke-width="2"/>
<circle cx="276" cy="75" r="7" fill="none" stroke="#555" stroke-width="2"/>
<text x="235" y="138" font-size="14">B</text>
</svg>"##
                .to_owned();
            (
                "Compare the solid center circles A and B strictly by rendered diameter.",
                svg,
                r#"<label><input type="radio" name="answer" value="a">A</label>
<label><input type="radio" name="answer" value="b">B</label>
<label><input type="radio" name="answer" value="equal">Equal</label>"#
                    .to_owned(),
            )
        }
        TrapKind::CountingGrid => {
            let count = grid_circle_count(nonce);
            let mut shapes = String::new();
            for idx in 0..9usize {
                let col = idx % 3;
                let row = idx / 3;
                let cx = 40 + col * 50;
                let cy = 40 + row * 40;
                if idx < count {
                    let _ = write!(
                        &mut shapes,
                        r##"<circle cx="{cx}" cy="{cy}" r="12" fill="#111"/>"##
                    );
                } else {
                    let x = cx - 11;
                    let y = cy - 11;
                    let _ = write!(
                        &mut shapes,
                        r##"<rect x="{x}" y="{y}" width="22" height="22" fill="#777"/>"##
                    );
                }
            }
            let svg = format!(
                r#"<svg width="200" height="160" viewBox="0 0 200 160" role="img" aria-label="counting grid">{shapes}</svg>"#
            );
            (
                "Count the exact number of dark circles in the grid.",
                svg,
                r#"<input type="text" name="answer" placeholder="count">"#.to_owned(),
            )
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
