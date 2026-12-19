//! `HtmlElementTables` (the parts the balancer reads) and `TagBalancingHtmlStreamEventReceiver`
//! (owasp-java-html-sanitizer 20260101.1), with the nesting limit `HtmlSanitizer` sets (256).

use super::element_tables::{CAN_CONTAIN, IMPLIED, NAMES, RESUMABLE, TEXT_CONTENT_MODEL};
use super::lexer::{Receiver, canonical_element_name, is_literal_content, is_void};

const TEXT_NODE: isize = -1;

fn index_for_name(name: &str) -> usize {
    static MAP: std::sync::OnceLock<std::collections::HashMap<&'static str, usize>> =
        std::sync::OnceLock::new();
    let map = MAP.get_or_init(|| NAMES.iter().enumerate().map(|(i, n)| (*n, i)).collect());
    map.get(name).copied().unwrap_or_else(|| map["xcustom"])
}

fn bit(packed: &[u32], i: usize) -> bool {
    packed[i >> 5] & (1 << (i & 0x1f)) != 0
}

/// The constructor's derived indices and `FREE_WRAPPERS`.
struct Tables {
    custom: usize,
    a: usize,
    body: usize,
    ol: usize,
    ul: usize,
    li: usize,
    select: usize,
    option: usize,
    script: usize,
    style: usize,
    nofeature: [usize; 3],
    /// Indexed by descendant: (allowed containers, implied).
    free_wrappers: Vec<Option<(Vec<bool>, Vec<usize>)>>,
}

fn tables() -> &'static Tables {
    static T: std::sync::OnceLock<Tables> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let i = index_for_name;
        let (dir, ol, ul, li) = (i("dir"), i("ol"), i("ul"), i("li"));
        let (select, option) = (i("select"), i("option"));
        // Upstream looks up "opgroup", which resolves to the custom element index.
        let optgroup = i("opgroup");
        let (table, tbody, tfoot, thead, tr, td, th) = (
            i("table"),
            i("tbody"),
            i("tfoot"),
            i("thead"),
            i("tr"),
            i("td"),
            i("th"),
        );
        let (caption, col, colgroup) = (i("caption"), i("col"), i("colgroup"));
        let wrappers: Vec<(usize, Vec<usize>, Vec<usize>)> = vec![
            (li, vec![dir, ol, ul, li], vec![ul]),
            (option, vec![select, optgroup, option], vec![select]),
            (optgroup, vec![select, optgroup], vec![select]),
            (td, vec![tr, td, th], vec![table, tbody, tr]),
            (th, vec![tr, td, th], vec![table, tbody, tr]),
            (
                tr,
                vec![tbody, thead, tfoot, tr, td, th],
                vec![table, tbody],
            ),
            (tbody, vec![table, thead, tbody, tfoot], vec![table]),
            (thead, vec![table, thead, tbody, tfoot], vec![table]),
            (tfoot, vec![table, thead, tbody, tfoot], vec![table]),
            (caption, vec![table], vec![table]),
            (col, vec![colgroup], vec![table, colgroup]),
            (colgroup, vec![table], vec![table]),
        ];
        let max_desc = wrappers.iter().map(|w| w.0).max().unwrap();
        let mut free_wrappers = vec![None; max_desc + 1];
        for (desc, allowed, implied) in wrappers {
            let max = *allowed.iter().max().unwrap();
            let mut bits = vec![false; max + 1];
            for a in allowed {
                bits[a] = true;
            }
            free_wrappers[desc] = Some((bits, implied));
        }
        Tables {
            custom: i("xcustom"),
            a: i("a"),
            body: i("body"),
            ol,
            ul,
            li,
            select,
            option,
            script: i("script"),
            style: i("style"),
            nofeature: [i("noscript"), i("noframes"), i("noembed")],
            free_wrappers,
        }
    })
}

fn can_contain_text(index: usize) -> bool {
    TEXT_CONTENT_MODEL[index] & 8 != 0
}

/// `HtmlElementTables.canContain`.
fn tables_can_contain(parent: usize, child: isize) -> bool {
    if tables().nofeature.contains(&parent) {
        return true;
    }
    if child == TEXT_NODE {
        can_contain_text(parent)
    } else {
        bit(CAN_CONTAIN, parent * NAMES.len() + child as usize)
    }
}

/// `HtmlElementTables.impliedElements`.
fn implied_elements(anc: usize, desc: isize) -> Vec<usize> {
    let t = tables();
    if desc == t.script as isize || desc == t.style as isize {
        return Vec::new();
    }
    if desc != TEXT_NODE
        && let Some(Some((allowed, implied))) = t.free_wrappers.get(desc as usize)
        && anc < allowed.len()
        && !allowed[anc]
    {
        return implied.clone();
    }
    if desc != TEXT_NODE
        && let Some((_, rows)) = IMPLIED.iter().find(|(a, _)| *a == anc)
        && let Some((_, implied)) = rows.iter().find(|(d, _)| *d as isize == desc)
    {
        return implied.to_vec();
    }
    let one_implied = if anc == t.ol || anc == t.ul {
        Some(t.li)
    } else if anc == t.select {
        Some(t.option)
    } else {
        None
    };
    match one_implied {
        // Upstream returns the `li` array in both cases.
        Some(one) if desc != one as isize => vec![t.li],
        _ => Vec::new(),
    }
}

const IN: u8 = 1;
const BUTTON: u8 = 2;
const LIST_ITEM: u8 = 4;
const TABLE: u8 = 8;
const SELECT: u8 = 16;

fn scopes() -> &'static (Vec<u8>, Vec<u8>) {
    static S: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let i = index_for_name;
        let mut by_element = vec![0u8; NAMES.len()];
        let in_scope = [
            "applet", "caption", "html", "table", "td", "th", "marquee", "object", "template",
        ];
        for n in in_scope {
            by_element[i(n)] |= IN;
        }
        for n in ["dir", "ol", "ul"].iter().chain(in_scope.iter()) {
            by_element[i(n)] |= LIST_ITEM;
        }
        for n in ["button"].iter().chain(in_scope.iter()) {
            by_element[i(n)] |= BUTTON;
        }
        for n in ["html", "table", "template"] {
            by_element[i(n)] |= TABLE;
        }
        for s in by_element.iter_mut() {
            *s |= SELECT;
        }
        for n in ["optgroup", "option"] {
            by_element[i(n)] &= !SELECT;
        }
        for n in ["noembed", "noframes", "noscript"] {
            by_element[i(n)] = IN | BUTTON | LIST_ITEM | TABLE | SELECT;
        }
        let mut for_end_tag = vec![IN; NAMES.len()];
        for n in [
            "caption", "col", "colgroup", "table", "tbody", "tfoot", "thead", "tr", "td", "th",
        ] {
            for_end_tag[i(n)] = TABLE;
        }
        for_end_tag[i("select")] = SELECT;
        for_end_tag[i("p")] = BUTTON;
        for_end_tag[i("li")] = LIST_ITEM;
        (by_element, for_end_tag)
    })
}

fn is_header_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 2 && (b[0] | 32) == b'h' && b[1] <= b'9'
}

fn is_html_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{c}' | '\r')
}

/// `TagBalancingHtmlStreamEventReceiver`.
pub struct Balancer<R> {
    pub underlying: R,
    nesting_limit: usize,
    open_elements: Vec<usize>,
    to_resume_in_reverse: Vec<usize>,
}

impl<R: Receiver> Balancer<R> {
    pub fn new(underlying: R, nesting_limit: usize) -> Self {
        Balancer {
            underlying,
            nesting_limit,
            open_elements: Vec::new(),
            to_resume_in_reverse: Vec::new(),
        }
    }

    fn prepare_for_content(&mut self, el: isize) {
        let t = tables();
        let mut n_open = self.open_elements.len();
        {
            let top = if n_open != 0 {
                self.open_elements[n_open - 1]
            } else {
                t.body
            };
            let implied = implied_elements(top, el);
            if !implied.is_empty() {
                let start = implied.iter().position(|&i| i == top).map_or(0, |p| p + 1);
                for &imp in &implied[start..] {
                    self.underlying.open_tag(NAMES[imp].to_owned(), Vec::new());
                    self.open_elements.push(imp);
                    n_open += 1;
                }
            }
        }
        if n_open != 0 {
            let mut top = self.open_elements[n_open - 1];
            loop {
                let can = self.can_contain(el, top, n_open - 1)
                    && !(el == t.a as isize && self.open_elements.contains(&t.a));
                if can {
                    break;
                }
                if self.open_elements.len() < self.nesting_limit {
                    self.underlying.close_tag(NAMES[top].to_owned());
                }
                n_open -= 1;
                self.open_elements.remove(n_open);
                if bit(RESUMABLE, top) && top as isize != el {
                    self.to_resume_in_reverse.push(top);
                }
                if n_open == 0 {
                    break;
                }
                top = self.open_elements[n_open - 1];
            }
        }
        while let Some(&to_resume) = self.to_resume_in_reverse.last() {
            let n = self.open_elements.len();
            if (n == 0 || self.can_contain(to_resume as isize, self.open_elements[n - 1], n))
                && self.can_contain(el, to_resume, n)
            {
                self.to_resume_in_reverse.pop();
                if self.open_elements.len() < self.nesting_limit {
                    self.underlying
                        .open_tag(NAMES[to_resume].to_owned(), Vec::new());
                }
                self.open_elements.push(to_resume);
            } else {
                break;
            }
        }
    }

    /// `canContain(child, container, containerIndexOnStack)`. Upstream passes the stack size as the index when
    /// resuming; `openElements.get` is then only reached through transparent ancestors below it.
    fn can_contain(&self, child: isize, container: usize, container_index: usize) -> bool {
        let t = tables();
        if child == TEXT_NODE && is_literal_content(NAMES[container]) {
            for i in (0..container_index).rev() {
                if self.open_elements[i] == t.select {
                    return false;
                }
            }
        }
        let mut anc = container;
        let mut anc_index = container_index;
        loop {
            if tables_can_contain(anc, child) {
                return true;
            }
            if !matches!(
                NAMES[anc],
                "a" | "audio" | "canvas" | "del" | "ins" | "map" | "object" | "video"
            ) {
                return false;
            }
            if anc_index == 0 {
                return tables_can_contain(t.body, child);
            }
            anc_index -= 1;
            anc = self.open_elements[anc_index];
        }
    }
}

impl<R: Receiver> Receiver for Balancer<R> {
    fn open_document(&mut self) {
        self.underlying.open_document();
    }

    fn close_document(&mut self) {
        for i in (0..self.nesting_limit.min(self.open_elements.len())).rev() {
            self.underlying
                .close_tag(NAMES[self.open_elements[i]].to_owned());
        }
        self.open_elements.clear();
        self.to_resume_in_reverse.clear();
        self.underlying.close_document();
    }

    fn open_tag(&mut self, name: String, attrs: Vec<String>) {
        let canon = canonical_element_name(&name);
        let el = index_for_name(&canon);
        if el == tables().custom {
            if self.open_elements.len() < self.nesting_limit {
                self.underlying.open_tag(name, attrs);
            }
            return;
        }
        self.prepare_for_content(el as isize);
        if self.open_elements.len() < self.nesting_limit {
            self.underlying.open_tag(NAMES[el].to_owned(), attrs);
            if !is_void(&canon) {
                self.open_elements.push(el);
            }
        }
    }

    fn close_tag(&mut self, name: String) {
        let mut canon = canonical_element_name(&name);
        let mut el = index_for_name(&canon);
        if el == tables().custom {
            if self.open_elements.len() < self.nesting_limit {
                self.underlying.close_tag(name);
            }
            return;
        }
        let (by_element, for_end_tag) = scopes();
        let blocking = for_end_tag[el];
        let mut index = None;
        let header = is_header_name(&canon);
        for i in (0..self.open_elements.len()).rev() {
            let open = self.open_elements[i];
            if header && is_header_name(NAMES[open]) {
                el = open;
                index = Some(i);
                canon = NAMES[open].to_owned();
                break;
            }
            if !header && open == el {
                index = Some(i);
                break;
            }
            if by_element[open] & blocking != 0 {
                break;
            }
        }
        let _ = canon;
        let Some(index) = index else { return };
        let mut last = self.open_elements.len();
        while last > index + 1 {
            last -= 1;
            let unclosed = self.open_elements.remove(last);
            if last + 1 < self.nesting_limit {
                self.underlying.close_tag(NAMES[unclosed].to_owned());
            }
            if bit(RESUMABLE, unclosed) {
                self.to_resume_in_reverse.push(unclosed);
            }
        }
        if self.open_elements.len() < self.nesting_limit {
            self.underlying.close_tag(NAMES[el].to_owned());
        }
        self.open_elements.remove(index);
    }

    fn text(&mut self, text: String) {
        if text.chars().all(is_html_space) {
            if let Some(&top) = self.open_elements.last()
                && (!can_contain_text(top)
                    || !implied_elements(top, tables().a as isize).is_empty())
            {
                return;
            }
        } else {
            self.prepare_for_content(TEXT_NODE);
        }
        if self.open_elements.len() < self.nesting_limit {
            self.underlying.text(text);
        }
    }
}
