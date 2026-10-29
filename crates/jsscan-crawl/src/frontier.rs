//! The crawl frontier: a priority queue with URL dedupe and cancel capture.
//!
//! Ported from the `pqueue` section of `internal/crawl/crawl.go`. Ordering is
//! priority first, then depth — so a sitemap at depth 4 still beats an ordinary page at
//! depth 1, because the priority ladder encodes how much a URL is worth reading.
//!
//! **Capture exists because a scan can be stopped.** When it is, the pending queue is
//! what a resume continues with; without it, resume restarts from the host seeds and
//! re-fetches everything already seen. The captured items carry the fields the resume
//! path needs to re-seed the frontier, not just the URL.
//!
//! Dedupe is keyed on the normalised URL, so `http://host/x#a` and `https://host/x`
//! cannot both enter the queue.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};

use serde::{Deserialize, Serialize};

use crate::normalize::normalize_url;

/// One pending URL, with the provenance a resume needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierItem {
    pub url: String,
    pub host: String,
    pub scheme: String,
    pub source: String,
    pub depth: u32,
    pub priority: u32,
}

/// Heap entry: lower priority and shallower depth come out first.
#[derive(Debug, Eq)]
struct Entry {
    priority: u32,
    depth: u32,
    item: FrontierItem,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority
            && self.depth == other.depth
            && self.item.url == other.item.url
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap, so the ordering is reversed here: the entry that
        // should come out first must compare as greater.
        other
            .priority
            .cmp(&self.priority)
            .then_with(|| other.depth.cmp(&self.depth))
            .then_with(|| other.item.url.cmp(&self.item.url))
    }
}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The pending queue.
#[derive(Default)]
pub struct Frontier {
    heap: BinaryHeap<Entry>,
    seen: HashSet<String>,
}

impl Frontier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a URL. `false` means it was already queued or already popped.
    ///
    /// The normalised form is the dedupe key, and it is also what gets stored: a caller
    /// that passes a raw URL gets the cleaned one back on pop.
    pub fn push(&mut self, mut item: FrontierItem) -> bool {
        let normalized = normalize_url(&item.url);
        let key = if normalized.is_empty() {
            item.url.clone()
        } else {
            normalized.clone()
        };
        if !self.seen.insert(key) {
            return false;
        }
        if !normalized.is_empty() {
            item.url = normalized;
        }
        self.heap.push(Entry {
            priority: item.priority,
            depth: item.depth,
            item,
        });
        true
    }

    pub fn pop(&mut self) -> Option<FrontierItem> {
        self.heap.pop().map(|entry| entry.item)
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Empty the queue into a vector, highest priority first.
    ///
    /// This is the cancel path: what is captured is the work that had been discovered
    /// but not fetched.
    pub fn capture(&mut self) -> Vec<FrontierItem> {
        let mut out = Vec::with_capacity(self.heap.len());
        while let Some(entry) = self.heap.pop() {
            out.push(entry.item);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(url: &str, priority: u32, depth: u32) -> FrontierItem {
        FrontierItem {
            url: url.to_string(),
            host: "a.test".to_string(),
            scheme: "https".to_string(),
            source: "link".to_string(),
            depth,
            priority,
        }
    }

    #[test]
    fn lower_priority_comes_out_first() {
        let mut frontier = Frontier::new();
        frontier.push(item("https://a.test/b", 20, 1));
        frontier.push(item("https://a.test/robots.txt", 0, 1));
        frontier.push(item("https://a.test/app.js", 2, 1));

        let order: Vec<String> = std::iter::from_fn(|| frontier.pop())
            .map(|entry| entry.url)
            .collect();
        assert_eq!(
            order,
            vec![
                "https://a.test/robots.txt",
                "https://a.test/app.js",
                "https://a.test/b",
            ]
        );
    }

    #[test]
    fn depth_breaks_a_priority_tie() {
        let mut frontier = Frontier::new();
        frontier.push(item("https://a.test/deep", 20, 4));
        frontier.push(item("https://a.test/shallow", 20, 1));
        assert_eq!(frontier.pop().expect("first").url, "https://a.test/shallow");
    }

    #[test]
    fn duplicates_are_refused_after_normalisation() {
        let mut frontier = Frontier::new();
        assert!(frontier.push(item("http://A.test/x?utm_source=a#frag", 20, 1)));
        assert!(
            !frontier.push(item("https://a.test/x", 20, 2)),
            "the same page over another scheme is a duplicate"
        );
        assert_eq!(frontier.len(), 1);
        // The stored URL is the normalised one.
        assert_eq!(frontier.pop().expect("one").url, "https://a.test/x");
    }

    #[test]
    fn capture_drains_the_queue_in_priority_order() {
        let mut frontier = Frontier::new();
        frontier.push(item("https://a.test/b", 20, 1));
        frontier.push(item("https://a.test/robots.txt", 0, 0));

        let captured = frontier.capture();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].url, "https://a.test/robots.txt");
        assert_eq!(captured[0].source, "link");
        assert!(frontier.is_empty(), "capture empties the queue");
    }

    #[test]
    fn a_captured_item_can_be_pushed_back() {
        let mut frontier = Frontier::new();
        frontier.push(item("https://a.test/x", 20, 1));
        let captured = frontier.capture();

        let mut resumed = Frontier::new();
        for entry in captured {
            assert!(resumed.push(entry), "a resume re-seeds without loss");
        }
        assert_eq!(resumed.len(), 1);
    }
}
