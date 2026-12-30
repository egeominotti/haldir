//! What a node has chosen for its bait. Every page and every check asks for it, so each thread works it out once.

use std::cell::RefCell;

#[derive(Clone, Copy)]
pub(super) enum Mark { Prefix, Rel, Json, Style, Element, JsonLdShape, Comment, Anchor, JsonLd }

/// In the order of [`Mark`].
const NAMES: [&[u8]; 9] = [
    b"haldir-stealth-prefix-v2", b"haldir-stealth-rel-v1", b"haldir-stealth-json-v1", b"haldir-stealth-style-v1", b"haldir-stealth-element-v1",
    b"haldir-stealth-jsonld-shape-v1", b"haldir-stealth-comment-v1", b"haldir-stealth-anchor-v1", b"haldir-stealth-jsonld-v1",
];

/// A node secret with the random bytes of all its marks.
type Known = ([u8; 32], [[u8; 32]; NAMES.len()]);

thread_local! {
    static LAST: RefCell<Option<Known>> = const { RefCell::new(None) };
}

/// Random bytes that decide one of the choices. They are the same for as long as the node keeps its secret.
pub(super) fn mark(node_secret: &[u8; 32], which: Mark) -> [u8; 32] {
    LAST.with_borrow_mut(|last| {
        let (_, marks) = match last {
            Some(known) if known.0 == *node_secret => known,
            _ => last.insert((*node_secret, NAMES.map(|name| *blake3::keyed_hash(node_secret, name).as_bytes()))),
        };
        marks.get(which as usize).copied().unwrap_or_default()
    })
}

#[cfg(test)]
mod tests {
    use super::{Mark, NAMES, mark};

    #[test]
    fn each_mark_belongs_to_its_name_and_its_node() {
        let all = [Mark::Prefix, Mark::Rel, Mark::Json, Mark::Style, Mark::Element, Mark::JsonLdShape, Mark::Comment, Mark::Anchor, Mark::JsonLd];
        for node in [[1u8; 32], [2; 32], [1; 32]] {
            for (which, name) in all.iter().zip(NAMES) { assert_eq!(mark(&node, *which), *blake3::keyed_hash(&node, name).as_bytes()); }
        }
    }
}
