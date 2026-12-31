//! A small reader for the part of YAML that GitHub workflow files use.
//!
//! bhote's lock file has no YAML library, and a check that decides what
//! is safe must not guess. So this reader has one rule: whatever it does
//! not fully understand is an error with a line number, never a partial
//! answer. The caller turns that error into "can't tell".
//!
//! Understood: block and flow mappings and lists, plain, quoted and
//! block text, comments, anchors and aliases. Not understood, and
//! refused: tags, merge keys, `?` keys, several documents in one file,
//! tabs as indentation, and a key given twice.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Line where the value starts, counted from 1.
    pub line: usize,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Empty,
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
    pub fn items(&self) -> &[Node] {
        match &self.value {
            Value::List(l) => l,
            _ => &[],
        }
    }
    pub fn entries(&self) -> &[(String, Node)] {
        match &self.value {
            Value::Map(m) => m,
            _ => &[],
        }
    }
    /// Every piece of text below this node, with its line.
    pub fn texts<'a>(&'a self, out: &mut Vec<(&'a str, usize)>) {
        match &self.value {
            Value::Empty => {}
            Value::Text(t) => out.push((t, self.line)),
            Value::List(l) => l.iter().for_each(|n| n.texts(out)),
            Value::Map(m) => m.iter().for_each(|(_, n)| n.texts(out)),
        }
    }
    fn size(&self) -> usize {
        1 + match &self.value {
            Value::List(l) => l.iter().map(Node::size).sum(),
            Value::Map(m) => m.iter().map(|(_, n)| n.size()).sum(),
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    pub line: usize,
    pub why: &'static str,
}

type Res<T> = Result<T, Unreadable>;

/// Aliases can repeat a value; this stops them from growing without end.
const MAX_NODES: usize = 200_000;
const MAX_DEPTH: usize = 64;

struct Reader {
    lines: Vec<String>,
    at: usize,
    anchors: HashMap<String, Node>,
    nodes: usize,
    depth: usize,
    /// The file ends in the middle of its last line.
    cut_short: bool,
}

pub fn read(text: &str) -> Res<Node> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut r = Reader {
        lines: text
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect(),
        at: 0,
        anchors: HashMap::new(),
        nodes: 0,
        depth: 0,
        cut_short: !text.ends_with('\n'),
    };
    r.skip_blank();
    if r.line().is_some_and(|l| l.starts_with('%')) {
        return r.err("directives are not supported");
    }
    if r.line()
        .is_some_and(|l| l == "---" || l.starts_with("--- #"))
    {
        r.at += 1;
    }
    let node = r.block(0)?;
    r.skip_blank();
    if r.line().is_some_and(|l| l.trim_end() == "...") {
        r.at += 1;
        r.skip_blank();
    }
    if r.line().is_some() {
        return r.err("text that does not fit the indentation, or a second document");
    }
    Ok(node)
}

fn indent_of(l: &str) -> usize {
    l.len() - l.trim_start_matches(' ').len()
}

fn is_blank(l: &str) -> bool {
    let t = l.trim_start_matches([' ', '\t']);
    t.is_empty() || t.starts_with('#')
}

fn is_dash(s: &str) -> bool {
    s == "-" || s.starts_with("- ")
}

/// Cuts a ` #` comment off plain text.
fn cut_comment(s: &str) -> &str {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'#' && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') {
            return s[..i].trim_end_matches([' ', '\t']);
        }
    }
    s.trim_end_matches([' ', '\t'])
}

/// `key: rest` → (key, offset of rest). `None` when the text is no key.
fn split_key(s: &str) -> Option<(String, usize)> {
    let first = s.chars().next()?;
    if first == '"' || first == '\'' {
        let (key, used) = quoted(s).ok()??;
        let after = &s[used..];
        let gap = after.len() - after.trim_start().len();
        let after = &after[gap..];
        return (after == ":" || after.starts_with(": ")).then(|| (key, used + gap + 1));
    }
    if matches!(
        first,
        '[' | '{' | '#' | '|' | '>' | '&' | '*' | '!' | '%' | '@' | '`'
    ) {
        return None;
    }
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'#' && i > 0 && b[i - 1] == b' ' {
            return None;
        }
        if b[i] == b':' && (i + 1 == b.len() || b[i + 1] == b' ' || b[i + 1] == b'\t') {
            return Some((s[..i].trim_end().to_string(), i + 1));
        }
    }
    None
}

/// Quoted text at the start of `s`: (value, bytes used), or `None` when
/// it does not end in `s`. Line breaks inside are folded.
fn quoted(s: &str) -> Result<Option<(String, usize)>, &'static str> {
    let mut it = s.char_indices().peekable();
    let Some((_, q)) = it.next() else {
        return Ok(None);
    };
    let mut out = String::new();
    while let Some((i, c)) = it.next() {
        if c == q {
            if q == '\'' && it.peek().is_some_and(|(_, n)| *n == '\'') {
                it.next();
                out.push('\'');
                continue;
            }
            return Ok(Some((out, i + 1)));
        }
        if c == '\n' {
            let kept = out.trim_end_matches([' ', '\t']).len();
            out.truncate(kept);
            let mut breaks = 1;
            while let Some((_, n)) = it.peek() {
                match n {
                    '\n' => breaks += 1,
                    ' ' | '\t' => {}
                    _ => break,
                }
                it.next();
            }
            out.push_str(&if breaks == 1 {
                " ".to_string()
            } else {
                "\n".repeat(breaks - 1)
            });
            continue;
        }
        if q == '"' && c == '\\' {
            let Some((_, e)) = it.next() else {
                return Ok(None);
            };
            let mut hex = |n: usize| -> Option<char> {
                let mut v = 0;
                for _ in 0..n {
                    v = v * 16 + it.next()?.1.to_digit(16)?;
                }
                char::from_u32(v)
            };
            match e {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '0' => out.push('\0'),
                'e' => out.push('\u{1b}'),
                '"' | '\\' | '/' | ' ' => out.push(e),
                'x' => out.push(hex(2).ok_or("bad escape")?),
                'u' => out.push(hex(4).ok_or("bad escape")?),
                'U' => out.push(hex(8).ok_or("bad escape")?),
                '\n' => {
                    while it
                        .next_if(|(_, n)| matches!(n, ' ' | '\t' | '\n'))
                        .is_some()
                    {}
                }
                _ => return Err("bad escape"),
            }
            continue;
        }
        out.push(c);
    }
    Ok(None)
}

impl Reader {
    fn line(&self) -> Option<&str> {
        self.lines.get(self.at).map(String::as_str)
    }

    fn err<T>(&self, why: &'static str) -> Res<T> {
        Err(Unreadable {
            line: self.at + 1,
            why,
        })
    }

    fn skip_blank(&mut self) {
        while self.line().is_some_and(is_blank) {
            self.at += 1;
        }
    }

    fn node(&mut self, line: usize, value: Value) -> Res<Node> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return self.err("too large");
        }
        Ok(Node { line, value })
    }

    /// The value whose lines are indented by at least `min`.
    fn block(&mut self, min: usize) -> Res<Node> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err("nested too deeply");
        }
        self.skip_blank();
        let at = self.at + 1;
        let Some(l) = self.line() else {
            self.depth -= 1;
            return self.node(at, Value::Empty);
        };
        let n = indent_of(l);
        if n < min {
            self.depth -= 1;
            return self.node(at, Value::Empty);
        }
        let rest = l[n..].to_string();
        if rest.starts_with('\t') {
            return self.err("tab used as indentation");
        }
        if n == 0 && (rest == "---" || rest == "..." || rest.starts_with("--- ")) {
            return self.err("more than one document");
        }
        let node = if is_dash(&rest) {
            self.list(n)?
        } else if rest == "?" || rest.starts_with("? ") {
            return self.err("`?` keys are not supported");
        } else if split_key(&rest).is_some() {
            self.map(n)?
        } else {
            // Text on its own line, continued at the same indentation.
            let parent = if rest.starts_with(['|', '>']) {
                min.saturating_sub(1)
            } else {
                n
            };
            self.value(n, parent, n.saturating_sub(1), n > 0)?
        };
        self.depth -= 1;
        Ok(node)
    }

    fn list(&mut self, n: usize) -> Res<Node> {
        let start = self.at + 1;
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            let Some(l) = self.line() else { break };
            if indent_of(l) != n || !is_dash(&l[n..]) {
                if indent_of(l) > n {
                    return self.err("indentation does not fit");
                }
                break;
            }
            // Blank the dash out: what follows is a value of its own.
            let mut line = l.to_string();
            line.replace_range(n..n + 1, " ");
            let col = indent_of(&line);
            let rest = line[col..].to_string();
            self.lines[self.at] = line;
            if rest.is_empty() || rest.starts_with('#') {
                self.at += 1;
                items.push(self.block(n + 1)?);
            } else if rest.starts_with('\t') {
                return self.err("tab used as indentation");
            } else if is_dash(&rest) || split_key(&rest).is_some() {
                items.push(self.block(n + 1)?);
            } else {
                items.push(self.value(col, n, n, true)?);
            }
        }
        self.node(start, Value::List(items))
    }

    fn map(&mut self, n: usize) -> Res<Node> {
        let start = self.at + 1;
        let mut entries: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_blank();
            let Some(l) = self.line() else { break };
            let ind = indent_of(l);
            if ind < n || (n == 0 && matches!(l.trim_end(), "..." | "---")) {
                break;
            }
            if ind > n {
                return self.err("indentation does not fit");
            }
            if is_dash(&l[n..]) {
                break;
            }
            if l[n..].starts_with('\t') {
                return self.err("tab used as indentation");
            }
            let Some((key, off)) = split_key(&l[n..]) else {
                return self.err("expected `key: value`");
            };
            if key == "<<" {
                return self.err("merge keys are not supported");
            }
            if entries.iter().any(|(k, _)| *k == key) {
                return self.err("the same key is given twice");
            }
            let col = n + off;
            let value = self.value(col, n, n, true)?;
            entries.push((key, value));
        }
        self.node(start, Value::Map(entries))
    }

    /// The value starting at column `col` of the current line. `parent`
    /// is the indentation a block value must exceed; text continues on
    /// lines indented by more than `fold`.
    fn value(&mut self, col: usize, parent: usize, fold: usize, nested: bool) -> Res<Node> {
        let line = self.at + 1;
        let full = self.line().unwrap_or_default().to_string();
        let gap = full[col..].len() - full[col..].trim_start_matches([' ', '\t']).len();
        let mut col = col + gap;
        let mut anchor = None;
        if full[col..].starts_with('&') {
            let name: String = full[col + 1..]
                .chars()
                .take_while(|c| !c.is_whitespace())
                .collect();
            col += 1 + name.len();
            col += full[col..].len() - full[col..].trim_start().len();
            if split_key(&full[col..]).is_some() || is_dash(&full[col..]) {
                return self.err("anchor in a place that is not supported");
            }
            anchor = Some(name);
        }
        let rest = &full[col..];
        let node = match rest.chars().next() {
            None | Some('#') => {
                self.at += 1;
                self.skip_blank();
                // A list may sit at the same indentation as its key.
                let same = self
                    .line()
                    .is_some_and(|l| indent_of(l) == parent && is_dash(&l[parent..]));
                if !nested {
                    self.node(line, Value::Empty)?
                } else {
                    let mut n = self.block(if same { parent } else { parent + 1 })?;
                    if n.value == Value::Empty {
                        n.line = line;
                    }
                    n
                }
            }
            Some('*') => {
                let name = cut_comment(&rest[1..]).to_string();
                let Some(target) = self.anchors.get(&name).cloned() else {
                    return self.err("unknown alias");
                };
                self.nodes += target.size();
                if self.nodes > MAX_NODES {
                    return self.err("too large");
                }
                self.at += 1;
                target
            }
            Some('!') => return self.err("tags are not supported"),
            Some('%' | '@' | '`') => return self.err("reserved character"),
            Some('|' | '>') => self.block_text(rest, parent)?,
            Some('"' | '\'') => {
                let (text, tail) = self.until(col, quoted)?;
                if !cut_comment(&tail).trim().is_empty() {
                    return self.err("text after a closing quote");
                }
                self.node(line, Value::Text(text))?
            }
            Some('[' | '{') => {
                let (value, tail) = self.until(col, |s| {
                    let mut f = Flow {
                        s,
                        at: 0,
                        depth: 0,
                        line,
                    };
                    f.value().map(|v| v.map(|v| (v, f.at)))
                })?;
                if !cut_comment(&tail).trim().is_empty() {
                    return self.err("text after a closing bracket");
                }
                self.nodes += value.size();
                value
            }
            Some(_) => self.plain(rest, fold)?,
        };
        if let Some(name) = anchor {
            self.anchors.insert(name, node.clone());
        }
        Ok(node)
    }

    /// Adds lines until `parse` is satisfied. Leaves `at` after them.
    /// Inside quotes and brackets indentation has no meaning.
    fn until<T>(
        &mut self,
        col: usize,
        mut parse: impl FnMut(&str) -> Result<Option<(T, usize)>, &'static str>,
    ) -> Res<(T, String)> {
        let mut s = self.line().unwrap_or_default()[col..].to_string();
        loop {
            match parse(&s) {
                Err(why) => return self.err(why),
                Ok(Some((v, used))) => {
                    self.at += 1;
                    return Ok((v, s[used..].to_string()));
                }
                Ok(None) => {
                    self.at += 1;
                    match self.line() {
                        Some(l) => {
                            s.push('\n');
                            let l = l.to_string();
                            s.push_str(&l);
                        }
                        None => return self.err("quote or bracket is never closed"),
                    }
                    if s.len() > 4 * 1024 * 1024 {
                        return self.err("too large");
                    }
                }
            }
        }
    }

    fn plain(&mut self, first: &str, fold: usize) -> Res<Node> {
        let line = self.at + 1;
        let head = cut_comment(first);
        let mut ended = head.len() < first.trim_end().len();
        let mut out = head.trim_matches([' ', '\t']).to_string();
        self.at += 1;
        let mut blanks = 0;
        let mut ahead = self.at;
        while !ended {
            let Some(l) = self.lines.get(ahead) else {
                break;
            };
            if l.trim().is_empty() {
                blanks += 1;
                ahead += 1;
                continue;
            }
            if indent_of(l) <= fold {
                break;
            }
            let t = l.trim_start();
            if t.starts_with('#') {
                break;
            }
            let part = cut_comment(t);
            if split_key(part).is_some() {
                self.at = ahead;
                return self.err("`key: value` inside plain text");
            }
            ended = part.len() < t.trim_end().len();
            out.push_str(&if blanks == 0 {
                " ".to_string()
            } else {
                "\n".repeat(blanks)
            });
            blanks = 0;
            out.push_str(part);
            ahead += 1;
            self.at = ahead;
        }
        if first.contains(": ") && split_key(head).is_some() {
            self.at = line - 1;
            return self.err("`key: value` inside plain text");
        }
        self.node(line, Value::Text(out))
    }

    fn block_text(&mut self, header: &str, parent: usize) -> Res<Node> {
        let literal = header.starts_with('|');
        let (mut keep, mut strip, mut given) = (false, false, None);
        for c in cut_comment(&header[1..]).trim().chars() {
            match c {
                '+' => keep = true,
                '-' => strip = true,
                '1'..='9' => given = c.to_digit(10).map(|d| d as usize),
                _ => return self.err("bad block text header"),
            }
        }
        self.at += 1;
        let first = self.at;
        let mut end = first;
        let mut width = given.map(|g| {
            // Counted from the parent's own indentation.
            parent + g
        });
        while let Some(l) = self.lines.get(end) {
            if l.trim_matches(' ').is_empty() {
                end += 1;
                continue;
            }
            let n = indent_of(l);
            match width {
                None if n > parent || (parent == 0 && n > 0) => width = Some(n),
                None => break,
                Some(w) if n < w => break,
                Some(_) => {}
            }
            end += 1;
        }
        let width = width.unwrap_or(0);
        let mut body: Vec<&str> = self.lines[first..end]
            .iter()
            .map(|l| l.get(width..).unwrap_or(""))
            .collect();
        let trailing = body.iter().rev().take_while(|l| l.is_empty()).count();
        body.truncate(body.len() - trailing);
        let mut out = String::new();
        if literal {
            out = body.join("\n");
        } else {
            let mut last_more = true;
            for (i, l) in body.iter().enumerate() {
                let more = l.starts_with([' ', '\t']);
                if i > 0 {
                    if l.is_empty() {
                        out.push('\n');
                        continue;
                    }
                    if more || last_more {
                        out.push('\n');
                    } else if !out.ends_with('\n') {
                        out.push(' ');
                    }
                }
                last_more = more;
                out.push_str(l);
            }
        }
        let unfinished = self.cut_short && trailing == 0 && end == self.lines.len();
        if !body.is_empty() && !strip && !unfinished {
            out.push('\n');
        }
        if keep {
            out.push_str(&"\n".repeat(trailing));
        }
        self.at = end;
        // Line of the first line of text, so callers can count from it.
        self.node(first + 1, Value::Text(out))
    }
}

/// `[a, b]` and `{a: b}`. `Ok(None)` means more lines are needed.
struct Flow<'a> {
    s: &'a str,
    at: usize,
    depth: usize,
    line: usize,
}

impl Flow<'_> {
    fn skip(&mut self) {
        loop {
            let r = &self.s[self.at..];
            let t = r.trim_start();
            self.at += r.len() - t.len();
            if t.starts_with('#')
                && (self.at == 0 || self.s[..self.at].ends_with([' ', '\n', '\t']))
            {
                self.at += t.find('\n').unwrap_or(t.len());
            } else {
                return;
            }
        }
    }

    fn here(&self, value: Value) -> Node {
        Node {
            line: self.line + self.s[..self.at.min(self.s.len())].matches('\n').count(),
            value,
        }
    }

    fn scalar(&mut self) -> Result<Option<String>, &'static str> {
        let r = &self.s[self.at..];
        match r.chars().next() {
            None => Ok(None),
            Some('"' | '\'') => Ok(quoted(r)?.map(|(t, used)| {
                self.at += used;
                t
            })),
            Some('&' | '*' | '!' | '|' | '>' | '%' | '@' | '`') => {
                Err("not supported inside brackets")
            }
            Some(_) => {
                let b = r.as_bytes();
                let mut i = 0;
                while i < b.len() {
                    match b[i] {
                        b',' | b'[' | b']' | b'{' | b'}' => break,
                        b':' if i + 1 == b.len() || b" \n\t,[]{}".contains(&b[i + 1]) => break,
                        b'#' if i > 0 && b" \n\t".contains(&b[i - 1]) => break,
                        _ => i += 1,
                    }
                }
                if i == b.len() {
                    return Ok(None);
                }
                self.at += i;
                Ok(Some(
                    r[..i].split_whitespace().collect::<Vec<_>>().join(" "),
                ))
            }
        }
    }

    fn value(&mut self) -> Result<Option<Node>, &'static str> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("nested too deeply");
        }
        self.skip();
        let out = match self.s[self.at..].chars().next() {
            None => return Ok(None),
            Some('[') => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.skip();
                    match self.s[self.at..].chars().next() {
                        None => return Ok(None),
                        Some(']') => {
                            self.at += 1;
                            break;
                        }
                        Some(',') => return Err("empty place in a list"),
                        Some(_) => {}
                    }
                    let Some(mut v) = self.value()? else {
                        return Ok(None);
                    };
                    self.skip();
                    // `[a: b]` is a list holding one mapping.
                    if self.s[self.at..].starts_with(':')
                        && let Value::Text(key) = &v.value
                    {
                        let key = key.clone();
                        self.at += 1;
                        let Some(inner) = self.value()? else {
                            return Ok(None);
                        };
                        v = Node {
                            line: v.line,
                            value: Value::Map(vec![(key, inner)]),
                        };
                        self.skip();
                    }
                    items.push(v);
                    match self.s[self.at..].chars().next() {
                        None => return Ok(None),
                        Some(',') => self.at += 1,
                        Some(']') => {}
                        Some(_) => return Err("list not understood"),
                    }
                }
                self.here(Value::List(items))
            }
            Some('{') => {
                self.at += 1;
                let mut entries: Vec<(String, Node)> = Vec::new();
                loop {
                    self.skip();
                    match self.s[self.at..].chars().next() {
                        None => return Ok(None),
                        Some('}') => {
                            self.at += 1;
                            break;
                        }
                        Some(',') => return Err("empty place in a mapping"),
                        Some(_) => {}
                    }
                    let Some(key) = self.scalar()? else {
                        return Ok(None);
                    };
                    self.skip();
                    let value = match self.s[self.at..].chars().next() {
                        None => return Ok(None),
                        Some(':') => {
                            self.at += 1;
                            self.skip();
                            match self.s[self.at..].chars().next() {
                                None => return Ok(None),
                                Some(',' | '}') => self.here(Value::Empty),
                                Some(_) => match self.value()? {
                                    Some(v) => v,
                                    None => return Ok(None),
                                },
                            }
                        }
                        Some(',' | '}') => self.here(Value::Empty),
                        Some(_) => return Err("mapping not understood"),
                    };
                    if entries.iter().any(|(k, _)| *k == key) {
                        return Err("the same key is given twice");
                    }
                    entries.push((key, value));
                    self.skip();
                    match self.s[self.at..].chars().next() {
                        None => return Ok(None),
                        Some(',') => self.at += 1,
                        Some('}') => {}
                        Some(_) => return Err("mapping not understood"),
                    }
                }
                self.here(Value::Map(entries))
            }
            Some(_) => {
                let Some(t) = self.scalar()? else {
                    return Ok(None);
                };
                self.here(Value::Text(t))
            }
        };
        self.depth -= 1;
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(n: &'a Node, path: &[&str]) -> &'a str {
        path.iter()
            .fold(n, |n, k| n.get(k).unwrap())
            .text()
            .unwrap()
    }

    #[test]
    fn reads_what_workflows_use() {
        let n = read(
            "# head\nname: CI # tail\non:\n  push: {branches: [main, 'rel/*']}\n  issues:\n\
             jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n    - uses: x/y@v1\n      with:\n        k: \"a: b\"\n\
             \x20   - name: two\n      run: |\n        echo one\n          two # kept\n\n        three\n    - run: >-\n        a\n        b\n",
        )
        .unwrap();
        assert_eq!(text(&n, &["name"]), "CI");
        let push = n.get("on").unwrap().get("push").unwrap();
        assert_eq!(
            push.get("branches").unwrap().items()[1].text(),
            Some("rel/*")
        );
        assert_eq!(
            n.get("on").unwrap().get("issues").unwrap().value,
            Value::Empty
        );
        let steps = n
            .get("jobs")
            .unwrap()
            .get("a")
            .unwrap()
            .get("steps")
            .unwrap()
            .items();
        assert_eq!(steps.len(), 3);
        assert_eq!(text(&steps[0], &["with", "k"]), "a: b");
        assert_eq!(
            text(&steps[1], &["run"]),
            "echo one\n  two # kept\n\nthree\n"
        );
        assert_eq!(steps[1].get("run").unwrap().line, 15);
        assert_eq!(text(&steps[2], &["run"]), "a b");
    }

    #[test]
    fn brackets_over_several_lines() {
        let n = read("a: [\n  one, # first\n  two,\n]\nb: {\n  k: [x: y],\n  l: ''\n}\nc: 1\n")
            .unwrap();
        assert_eq!(n.get("a").unwrap().items().len(), 2);
        assert_eq!(
            text(&n.get("b").unwrap().get("k").unwrap().items()[0], &["x"]),
            "y"
        );
        assert_eq!(text(&n, &["c"]), "1");
    }

    #[test]
    fn text_that_starts_on_the_next_line() {
        let n = read("a:\n  if:\n    | # why\n    x &&\n    y\n  q:\n    'one\n\ntwo'\nb: 1\n")
            .unwrap();
        assert_eq!(text(&n, &["a", "if"]), "x &&\ny\n");
        assert_eq!(text(&n, &["a", "q"]), "one\ntwo");
        assert_eq!(text(&n, &["b"]), "1");
    }

    #[test]
    fn aliases_repeat_a_value() {
        let n = read("a: &x\n  k: v\nb: *x\n").unwrap();
        assert_eq!(text(&n, &["b", "k"]), "v");
    }

    #[test]
    fn what_it_does_not_understand_is_an_error() {
        for (bad, line) in [
            ("a: 1\na: 2\n", 2),
            ("a: !!str x\n", 1),
            ("a:\n  <<: *b\n", 2),
            ("a: 1\n---\nb: 2\n", 2),
            ("a:\n\tb: 1\n", 2),
            ("a: 'open\nb: 2\n", 3),
            ("a: b: c\n", 1),
            ("a: *nope\n", 1),
            ("? a\n: b\n", 1),
            ("a: [1, 2\nb: 3\n", 3),
            ("a: [1, 2\n", 2),
            ("a:\n    b: 1\n  c: 2\n", 3),
        ] {
            assert_eq!(read(bad).map_err(|e| e.line), Err(line), "{bad:?}");
        }
    }

    #[test]
    fn repeated_aliases_cannot_grow_without_end() {
        let mut s = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let list = vec![format!("*a{}", i - 1); 10].join("\n- ");
            s.push_str(&format!("a{i}: &a{i}\n- {list}\n"));
        }
        assert_eq!(read(&s).unwrap_err().why, "too large");
    }
}
