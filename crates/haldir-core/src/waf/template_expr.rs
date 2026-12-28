use std::ops::Range;

/// Reads template expressions to the end that the engine sees. Jinja2, Twig and SpEL skip strings
/// and nested braces, so `{{'}}' and config.__class__}}` is one expression.
pub(super) struct Expressions {
    /// Whether a backslash escapes the next byte of a string. It does in Jinja2 and Twig, but not in
    /// SpEL or in raw FreeMarker strings, so a text that holds one is read in both ways.
    escapes: &'static [bool],
    /// Bytes that may still be read. Openings can overlap, so without a limit the work would grow
    /// with the square of the input.
    budget: usize,
    /// Length of the longest rest of the input that was searched whole and holds no match.
    searched: usize,
}

impl Expressions {
    pub(super) fn new(input: &[u8]) -> Self {
        let escapes: &[bool] = if input.contains(&b'\\') { &[true, false] } else { &[true] };
        Self { escapes, budget: input.len().saturating_mul(8 * escapes.len()), searched: 0 }
    }

    /// Whether `is_match` holds for an expression that goes on behind `first_close`, the first
    /// closing delimiter in `rest`. An expression starts at `rest` and behind each `open` in front
    /// of that delimiter, because an earlier opening can be text or part of a comment. `is_match`
    /// gets its place in `rest`: a search of its own for each would cost more than all the reading.
    pub(super) fn any_past(
        &mut self,
        rest: &[u8],
        (open, close): (&[u8], &[u8]),
        first_close: usize,
        is_match: impl Fn(Range<usize>) -> bool,
    ) -> bool {
        let head = rest.get(..first_close).unwrap_or(&[]);
        let later = head.windows(open.len()).enumerate().filter(|(_, w)| *w == open);
        std::iter::once(0).chain(later.map(|(at, _)| at + open.len())).any(|start| {
            let expr = rest.get(start..).unwrap_or(&[]);
            let first_close = first_close.saturating_sub(start);
            let is_match = |len: usize| is_match(start..start + len);
            self.escapes.iter().any(|&escapes| self.past(expr, close, first_close, escapes).is_some_and(is_match))
        })
    }

    /// The length of the expression at the start of `rest` if it goes on behind `first_close`. Text
    /// without a matching end is no expression. Once the budget is spent, which takes a flood of
    /// openings, all of `rest` counts as one.
    fn past(&mut self, rest: &[u8], close: &[u8], first_close: usize, escapes: bool) -> Option<usize> {
        // Ruby and JavaScript have strings in backticks; elsewhere a backtick is a syntax error.
        let skips = |b: &u8| matches!(b, b'"' | b'\'' | b'`' | b'{');
        if !rest.get(..first_close)?.iter().any(skips) {
            return None;
        }
        let mut quote = None;
        let mut depth = 0usize;
        let mut at = 0usize;
        while let Some(&byte) = rest.get(at) {
            if at >= self.budget {
                self.budget = 0;
                let is_new = rest.len() > self.searched;
                self.searched = self.searched.max(rest.len());
                return is_new.then_some(rest.len());
            }
            match (quote, byte) {
                (Some(_), b'\\') if escapes => at += 1,
                (Some(open), _) if open == byte => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'' | b'`') => quote = Some(byte),
                (None, _) if depth == 0 && rest.get(at..).is_some_and(|r| r.starts_with(close)) => break,
                (None, b'{') => depth += 1,
                (None, b'}') => depth = depth.saturating_sub(1),
                (None, _) => {}
            }
            at += 1;
        }
        self.budget = self.budget.saturating_sub(at);
        (at > first_close && at < rest.len()).then_some(at)
    }
}
