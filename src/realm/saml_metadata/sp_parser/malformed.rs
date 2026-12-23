//! A document that is not well-formed, as `SAMLParser`'s reader meets it: the reader delivers every event it
//! scanned before the fault and fails at the faulty construct (`XMLStreamException`, a `ParsingException`), so the
//! parsers' loops see the well-formed prefix of the document and then either end early or fail.
//!
//! `roxmltree` refuses such a document whole. [`cut`] finds the construct holding the error (the parser's error
//! position), keeps what came before it and closes the elements still open, so the prefix parses as a document; the
//! events the closing tags add are dropped by the caller ([`Cut::open`] of them, the last events of the stream).
//! Only the failure path comes here; a well-formed document is parsed once, as before.

/// The well-formed prefix of a document that is not well-formed.
pub(super) struct Cut {
    /// The prefix with an end tag for every element it leaves open.
    pub text: String,
    /// How many of the closing tags are the added ones.
    pub open: usize,
}

/// What precedes the construct that holds byte offset `fault`.
struct Scan<'a> {
    /// Where that construct starts.
    end: usize,
    /// The elements open there (raw names), each with whether anything but whitespace, comments and processing
    /// instructions came after its start tag.
    stack: Vec<(&'a str, bool)>,
    seen_root: bool,
}

fn scan(src: &str, fault: usize) -> Scan<'_> {
    let bytes = src.as_bytes();
    let fault = fault.min(bytes.len());
    let mut stack: Vec<(&str, bool)> = Vec::new();
    let mut seen_root = false;
    let mut i = 0;
    let mut end = fault;
    while i < fault {
        if bytes[i] != b'<' {
            // A text run (entity references, CDATA and character data are one coalesced event).
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            // Cut inside the run, or at the end of the input with the run unfinished.
            if i > fault || (i == fault && fault >= bytes.len()) {
                end = start;
                break;
            }
            if bytes[start..i].iter().any(|b| !b" \t\r\n".contains(b)) {
                mark_content(&mut stack);
            }
            end = i;
            continue;
        }
        let rest = &bytes[i..];
        let (stop, kind) = if rest.starts_with(b"<!--") {
            (find(rest, b"-->", 4).map(|k| k + 3), Kind::Other)
        } else if rest.starts_with(b"<![CDATA[") {
            (find(rest, b"]]>", 9).map(|k| k + 3), Kind::Text)
        } else if rest.starts_with(b"<?") {
            (find(rest, b"?>", 2).map(|k| k + 2), Kind::Other)
        } else if rest.starts_with(b"<!") {
            (find(rest, b">", 2).map(|k| k + 1), Kind::Other)
        } else if rest.starts_with(b"</") {
            (find(rest, b">", 2).map(|k| k + 1), Kind::End)
        } else {
            (tag_end(rest), Kind::Start)
        };
        let Some(stop) = stop.map(|k| i + k).filter(|&s| s <= fault) else {
            end = i;
            break;
        };
        match kind {
            Kind::Start => {
                let tag = &src[i + 1..stop - 1];
                let name = tag
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                seen_root = true;
                mark_content(&mut stack);
                if !tag.ends_with('/') {
                    stack.push((name, false));
                }
            }
            Kind::End => {
                stack.pop();
            }
            Kind::Text => mark_content(&mut stack),
            Kind::Other => {}
        }
        i = stop;
        end = i;
    }
    Scan {
        end,
        stack,
        seen_root,
    }
}

/// The prefix of `src` before the construct that holds byte offset `fault`, closed; `None` when no element of the
/// document survives (the fault is in the prolog or in the root start tag).
pub(super) fn cut(src: &str, fault: usize) -> Option<Cut> {
    let Scan {
        end,
        stack,
        seen_root,
    } = scan(src, fault);
    if !seen_root {
        return None;
    }
    let mut text = String::with_capacity(end + 16 * stack.len());
    text.push_str(&src[..end]);
    for (name, _) in stack.iter().rev() {
        text.push_str("</");
        text.push_str(name);
        text.push('>');
    }
    Some(Cut {
        text,
        open: stack.len(),
    })
}

/// An end tag `actual` that closes the parent of the open element, not the element: the reader answers it as the end
/// of both when the open element has no content yet (probed on 26.5.3: `<a><b></a>` is read as `<a><b></b></a>`, `<a><b>x</a>`
/// and `<a><b><c/></a>` fail, as does an end tag naming any other element, a grandparent too). `src` with the end
/// tag of the open element put before it, or `None` when this is not that case.
pub(super) fn close_both(src: &str, fault: usize, actual: &str) -> Option<String> {
    let Scan { end, stack, .. } = scan(src, fault);
    let [.., (parent, _), (top, false)] = stack.as_slice() else {
        return None;
    };
    if *parent != actual || !src[end..].starts_with("</") {
        return None;
    }
    let mut text = String::with_capacity(src.len() + top.len() + 3);
    text.push_str(&src[..end]);
    text.push_str("</");
    text.push_str(top);
    text.push('>');
    text.push_str(&src[end..]);
    Some(text)
}

enum Kind {
    Start,
    End,
    Text,
    Other,
}

fn mark_content(stack: &mut [(&str, bool)]) {
    if let Some(top) = stack.last_mut() {
        top.1 = true;
    }
}

/// The offset just past the `needle` found at or after `from`.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|k| from + k)
}

/// The length of the start tag at the beginning of `rest` (up to its `>`, quotes kept whole).
fn tag_end(rest: &[u8]) -> Option<usize> {
    let mut quote = 0u8;
    for (k, &b) in rest.iter().enumerate().skip(1) {
        match (quote, b) {
            (0, b'"' | b'\'') => quote = b,
            (q, b) if q != 0 && b == q => quote = 0,
            (0, b'>') => return Some(k + 1),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut_at(src: &str, needle: &str) -> Option<(String, usize)> {
        let fault = src.find(needle).unwrap();
        cut(src, fault).map(|c| (c.text, c.open))
    }

    #[test]
    fn the_prefix_before_the_faulty_construct_is_closed() {
        let src = "<a><b x=\"1\"/>t<c y=1></c></a>";
        assert_eq!(cut_at(src, "y=1"), Some(("<a><b x=\"1\"/>t</a>".into(), 1)));
        let src = "<a><b>t&nope;</b></a>";
        assert_eq!(cut_at(src, "&nope"), Some(("<a><b></b></a>".into(), 2)));
        let src = "<a><b></c></a>";
        assert_eq!(cut_at(src, "c>"), Some(("<a><b></b></a>".into(), 2)));
    }

    #[test]
    fn an_end_tag_of_the_parent_closes_an_element_without_content() {
        let close =
            |src: &str, at: &str, actual: &str| close_both(src, src.find(at).unwrap(), actual);
        assert_eq!(
            close("<a><b ></a>", "</a>", "a").as_deref(),
            Some("<a><b ></b></a>")
        );
        assert_eq!(
            close("<a><b> <!--c--></a>", "</a>", "a").as_deref(),
            Some("<a><b> <!--c--></b></a>")
        );
        // Text, a child, a grandparent's end tag or another name: no.
        assert_eq!(close("<a><b>x</a>", "</a>", "a"), None);
        assert_eq!(close("<a><b><c/></a>", "</a>", "a"), None);
        assert_eq!(close("<a><b><c></a>", "</a>", "a"), None);
        assert_eq!(close("<a><b></x>", "</x>", "x"), None);
    }

    #[test]
    fn no_root_no_prefix() {
        assert!(cut("<a x=1>", 5).is_none());
        assert!(cut("junk<a/>", 0).is_none());
    }
}
