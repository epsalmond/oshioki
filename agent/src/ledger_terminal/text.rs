//! Fitting text into terminal columns.
//!
//! Widths are display columns, not characters: a CJK host name takes two
//! columns a letter, and a line that is measured any other way pushes the
//! next column out of place.

use unicode_segmentation::UnicodeSegmentation as _;
use unicode_width::UnicodeWidthStr as _;

/// Marks text that was cut to fit.
pub const ELLIPSIS: &str = "…";

pub fn width(text: &str) -> usize {
    text.width()
}

fn clusters(text: &str) -> impl Iterator<Item = (&str, usize)> {
    text.graphemes(true)
        .map(|cluster| (cluster, width(cluster)))
}

/// Cuts text to `columns`, ending in an ellipsis when anything was lost.
pub fn fit(text: &str, columns: usize) -> String {
    if width(text) <= columns {
        return text.to_owned();
    }
    if columns == 0 {
        return String::new();
    }
    let mut fitted = String::new();
    let mut used = 0;
    for (cluster, cluster_width) in clusters(text) {
        if used + cluster_width + 1 > columns {
            break;
        }
        used += cluster_width;
        fitted.push_str(cluster);
    }
    fitted.push_str(ELLIPSIS);
    fitted
}

/// Pads text to exactly `columns`, cutting it if it is longer.
pub fn pad(text: &str, columns: usize) -> String {
    let mut padded = fit(text, columns);
    let missing = columns.saturating_sub(width(&padded));
    padded.extend(std::iter::repeat_n(' ', missing));
    padded
}

/// Wraps at spaces, and inside a word only when the word alone is too long.
/// A single space at the edge becomes the break. Nothing else is dropped: a
/// receipt that hides part of a value misleads.
pub fn wrap(text: &str, columns: usize) -> Vec<String> {
    let columns = columns.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        let mut used = 0;
        let mut words = paragraph.split_inclusive(' ').peekable();
        while let Some(word) = words.next() {
            // The second space of a run comes next, as a piece of its own.
            let in_run = words.peek().is_some_and(|next| next.starts_with(' '));
            let trimmed = word.trim_end_matches(' ');
            let word_width = width(trimmed);
            if used > 0 && used + word_width > columns {
                lines.push(std::mem::take(&mut line));
                used = 0;
            }
            for (cluster, cluster_width) in clusters(word) {
                if used + cluster_width > columns {
                    if cluster == " " && !trimmed.is_empty() && !in_run {
                        continue;
                    }
                    lines.push(std::mem::take(&mut line));
                    used = 0;
                }
                line.push_str(cluster);
                used += cluster_width;
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::{fit, pad, width, wrap};

    #[test]
    fn fits_by_display_column() {
        assert_eq!(fit("caddy", 5), "caddy");
        assert_eq!(fit("caddy.service", 6), "caddy…");
        // Two columns a letter: only two fit beside the ellipsis.
        assert_eq!(fit("お仕置き", 6), "お仕…");
        assert_eq!(fit("anything", 0), "");
        assert_eq!(width(&pad("お仕置き", 6)), 6);
        assert_eq!(pad("ab", 4), "ab  ");
    }

    #[test]
    fn wrapping_keeps_every_character() {
        assert_eq!(
            wrap("restart the web proxy", 11),
            ["restart the", "web proxy"]
        );
        let long = "x".repeat(25);
        assert_eq!(wrap(&long, 10).concat(), long);
        assert!(
            wrap("お仕置きを確認する", 5)
                .iter()
                .all(|line| width(line) <= 5)
        );
        let gap = format!("'a{}b'", " ".repeat(40));
        assert_eq!(wrap(&gap, 10).concat(), gap);
        assert_eq!(wrap("", 10), [""]);
        assert_eq!(wrap("a\nb", 10), ["a", "b"]);
    }
}
