//! Fixed-capacity O(1) index-linked LRU map (zero `unsafe`, zero duplicate key clones).

use std::collections::HashMap;
use std::hash::Hash;

struct LruNode<K, V> {
    key: K,
    val: V,
    prev: Option<usize>,
    next: Option<usize>,
}

pub(crate) struct BoundedLru<K, V> {
    cap: usize,
    nodes: Vec<LruNode<K, V>>,
    index: HashMap<K, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K: Eq + Hash + Copy, V> BoundedLru<K, V> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            nodes: Vec::with_capacity(cap),
            index: HashMap::with_capacity(cap),
            head: None,
            tail: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.index.len()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let &idx = self.index.get(key)?;
        self.nodes.get(idx).map(|n| &n.val)
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = match self.nodes.get(idx) {
            Some(n) => (n.prev, n.next),
            None => return,
        };
        match prev {
            Some(p) => {
                if let Some(pn) = self.nodes.get_mut(p) {
                    pn.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(nx) => {
                if let Some(nn) = self.nodes.get_mut(nx) {
                    nn.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(n) = self.nodes.get_mut(idx) {
            n.prev = None;
            n.next = None;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(n) = self.nodes.get_mut(idx) {
            n.prev = None;
            n.next = old_head;
        }
        match old_head {
            Some(h) => {
                if let Some(hn) = self.nodes.get_mut(h) {
                    hn.prev = Some(idx);
                }
            }
            None => self.tail = Some(idx),
        }
        self.head = Some(idx);
    }

    pub(crate) fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: K, init: F) -> Option<&mut V> {
        if self.cap == 0 {
            return None;
        }
        if let Some(&idx) = self.index.get(&key) {
            self.detach(idx);
            self.push_front(idx);
            return self.nodes.get_mut(idx).map(|n| &mut n.val);
        }
        let idx = if self.nodes.len() < self.cap {
            let new_idx = self.nodes.len();
            self.nodes.push(LruNode {
                key,
                val: init(),
                prev: None,
                next: None,
            });
            new_idx
        } else {
            let tail_idx = self.tail?;
            let evicted_key = self.nodes.get(tail_idx)?.key;
            self.index.remove(&evicted_key);
            self.detach(tail_idx);
            if let Some(node) = self.nodes.get_mut(tail_idx) {
                node.key = key;
                node.val = init();
            }
            tail_idx
        };
        self.push_front(idx);
        self.index.insert(key, idx);
        self.nodes.get_mut(idx).map(|n| &mut n.val)
    }
}
