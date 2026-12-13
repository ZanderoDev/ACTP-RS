use crate::error::{ACTPError, ACTPResult};
use regex::RegexBuilder;
use serde_json::{Map, Value};
use std::collections::HashMap;

pub const MAX_AST_DEPTH: usize = 16;
pub const MAX_AST_NODES: usize = 128;
pub const MAX_PLAN_STEPS: usize = 64;
pub const MAX_REGEX_PATTERN_CHARS: usize = 128;
pub const MAX_REGEX_INPUT_CHARS: usize = 4096;
pub const MAX_TEMPLATE_PLACEHOLDERS: usize = 32;
pub const MAX_TEMPLATE_OUTPUT_CHARS: usize = 65_536;

const BANNED_IDENTS: &[&str] = &[
    "__import__",
    "__builtins__",
    "__class__",
    "__subclasses__",
    "__globals__",
    "__dict__",
    "eval",
    "exec",
    "open",
    "compile",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "breakpoint",
    "input",
    "os",
    "sys",
    "subprocess",
    "importlib",
    "builtins",
];

#[derive(Debug, Clone)]
pub struct Plan {
    pub steps: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign { name: String, expr: Expr },
    Return(Expr),
}

#[derive(Debug, Clone)]
pub enum Expr {
    Literal(Value),
    Var(String),
    ToolCall {
        namespace: String,
        tool: String,
        kwargs: Vec<(String, Expr)>,
    },
    Pipe {
        input: Box<Expr>,
        op: PipeOp,
    },
    Branch {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Converge {
        init: Box<Expr>,
        max_steps: usize,
        tool_ns: String,
        tool_name: String,
    },
    QExtract {
        target: Box<Expr>,
        schema: Value,
    },
    Template {
        fmt: String,
        kwargs: Vec<(String, Expr)>,
    },
    GetField {
        target: Box<Expr>,
        key: String,
    },
    Cap(String),
}

#[derive(Debug, Clone)]
pub enum PipeOp {
    Filter(Pred),
    Select(Vec<String>),
    Count,
    GroupCount(String),
    Sort { field: String, descending: bool },
    Limit(usize),
    Slice { start: usize, end: Option<usize> },
    First,
    Join { right_var: String, on_field: String },
    MapTemplate(String),
}

#[derive(Debug, Clone)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
}

#[derive(Debug, Clone)]
pub enum Pred {
    And(Box<Pred>, Box<Pred>),
    Or(Box<Pred>, Box<Pred>),
    Not(Box<Pred>),
    Compare {
        field: String,
        op: CmpOp,
        value: Value,
    },
    Regex {
        field: String,
        pattern: String,
    },
}

pub const MAX_NFA_STATES: usize = 512;
pub const MAX_NFA_EPSILONS: usize = 1024;
pub const MAX_REGEX_GROUP_DEPTH: usize = 16;
pub const MAX_BOUNDED_REPEAT: usize = 64;

/// Deterministic compile-time NFA state & epsilon-transition budget estimator (ACTP v1.1.0).
/// Prevents bounded-repeat state explosions like `(a{100}){100}` BEFORE any memory allocation.
fn check_nfa_budget(pattern: &str) -> ACTPResult<(usize, usize)> {
    struct BudgetParser<'a> {
        b: &'a [u8],
        pos: usize,
        depth: usize,
        total_states: usize,
        total_eps: usize,
    }
    impl<'a> BudgetParser<'a> {
        fn add_cost(&mut self, states: usize, eps: usize) -> ACTPResult<()> {
            self.total_states = self.total_states.saturating_add(states);
            self.total_eps = self.total_eps.saturating_add(eps);
            if self.total_states > MAX_NFA_STATES {
                return Err(ACTPError::compile(
                    "UNSAFE_REGEX",
                    format!("Regex exceeds max NFA state budget ({MAX_NFA_STATES})."),
                ));
            }
            if self.total_eps > MAX_NFA_EPSILONS {
                return Err(ACTPError::compile(
                    "UNSAFE_REGEX",
                    format!("Regex exceeds max NFA epsilon-transition budget ({MAX_NFA_EPSILONS})."),
                ));
            }
            Ok(())
        }
        fn parse_alt(&mut self) -> ACTPResult<(usize, usize)> {
            let (mut s, mut e) = self.parse_concat()?;
            let mut branches = 1usize;
            while self.pos < self.b.len() && self.b[self.pos] == b'|' {
                self.pos += 1;
                let (bs, be) = self.parse_concat()?;
                s = s.saturating_add(bs);
                e = e.saturating_add(be);
                branches += 1;
            }
            if branches > 1 {
                self.add_cost(2, branches * 2)?;
                s = s.saturating_add(2);
                e = e.saturating_add(branches * 2);
            }
            Ok((s, e))
        }
        fn parse_concat(&mut self) -> ACTPResult<(usize, usize)> {
            let mut s = 0usize;
            let mut e = 0usize;
            let mut parts = 0usize;
            while self.pos < self.b.len() && self.b[self.pos] != b')' && self.b[self.pos] != b'|' {
                let (ps, pe) = self.parse_quant()?;
                s = s.saturating_add(ps);
                e = e.saturating_add(pe);
                if parts > 0 {
                    self.add_cost(0, 1)?;
                    e = e.saturating_add(1);
                }
                parts += 1;
            }
            if parts == 0 {
                self.add_cost(1, 0)?;
                return Ok((1, 0));
            }
            Ok((s, e))
        }
        fn parse_quant(&mut self) -> ACTPResult<(usize, usize)> {
            let (mut fs, mut fe) = self.parse_atom()?;
            if self.pos < self.b.len() {
                match self.b[self.pos] {
                    b'*' | b'+' | b'?' => {
                        let q = self.b[self.pos];
                        self.pos += 1;
                        if self.pos < self.b.len() && self.b[self.pos] == b'?' {
                            self.pos += 1;
                        }
                        let extra_e = if q == b'*' { 4 } else { 3 };
                        self.add_cost(2, extra_e)?;
                        fs = fs.saturating_add(2);
                        fe = fe.saturating_add(extra_e);
                    }
                    b'{' => {
                        let save = self.pos;
                        self.pos += 1;
                        let mut lo_s = String::new();
                        while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                            lo_s.push(self.b[self.pos] as char);
                            self.pos += 1;
                        }
                        let mut has_comma = false;
                        let mut hi_s = String::new();
                        if self.pos < self.b.len() && self.b[self.pos] == b',' {
                            has_comma = true;
                            self.pos += 1;
                            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                                hi_s.push(self.b[self.pos] as char);
                                self.pos += 1;
                            }
                        }
                        if self.pos < self.b.len() && self.b[self.pos] == b'}' && (!lo_s.is_empty() || !hi_s.is_empty()) {
                            self.pos += 1;
                            if self.pos < self.b.len() && self.b[self.pos] == b'?' {
                                self.pos += 1;
                            }
                            let lo: usize = if lo_s.is_empty() { 0 } else {
                                lo_s.parse().map_err(|_| ACTPError::compile("UNSAFE_REGEX", "Bounded quantifier overflow."))?
                            };
                            let hi_opt: Option<usize> = if !has_comma {
                                Some(lo)
                            } else if hi_s.is_empty() {
                                None
                            } else {
                                Some(hi_s.parse().map_err(|_| ACTPError::compile("UNSAFE_REGEX", "Bounded quantifier overflow."))?)
                            };
                            if lo > MAX_BOUNDED_REPEAT || hi_opt.map(|h| h > MAX_BOUNDED_REPEAT).unwrap_or(false) {
                                return Err(ACTPError::compile(
                                    "UNSAFE_REGEX",
                                    format!("Bounded quantifier exceeds safe linear NFA expansion limit ({MAX_BOUNDED_REPEAT})."),
                                ));
                            }
                            if let Some(hi) = hi_opt {
                                if hi < lo {
                                    return Err(ACTPError::compile("INVALID_REGEX", "Invalid quantifier range {m,n} with n < m."));
                                }
                            }
                            let total_copies = match hi_opt {
                                None => lo.saturating_add(1),
                                Some(h) => h,
                            };
                            let clones = total_copies.saturating_sub(1);
                            let extra_ws = match hi_opt {
                                None => 2,
                                Some(h) => 2 * (h - lo),
                            };
                            let extra_we = match hi_opt {
                                None => 4 + clones,
                                Some(h) => 3 * (h - lo) + clones,
                            };
                            let add_s = fs.saturating_mul(clones).saturating_add(extra_ws);
                            let add_e = fe.saturating_mul(clones).saturating_add(extra_we);
                            self.add_cost(add_s, add_e)?;
                            fs = fs.saturating_add(add_s);
                            fe = fe.saturating_add(add_e);
                        } else {
                            self.pos = save;
                        }
                    }
                    _ => {}
                }
            }
            Ok((fs, fe))
        }
        fn parse_atom(&mut self) -> ACTPResult<(usize, usize)> {
            let ch = self.b[self.pos];
            self.pos += 1;
            match ch {
                b'(' => {
                    self.depth += 1;
                    if self.depth > MAX_REGEX_GROUP_DEPTH {
                        return Err(ACTPError::compile(
                            "UNSAFE_REGEX",
                            format!("Regex group nesting exceeds safe limit ({MAX_REGEX_GROUP_DEPTH})."),
                        ));
                    }
                    if self.pos < self.b.len() && self.b[self.pos] == b'?' {
                        self.pos += 1;
                        if self.pos < self.b.len() && self.b[self.pos] == b':' {
                            self.pos += 1;
                        } else {
                            return Err(ACTPError::compile("UNSAFE_REGEX", "Lookarounds/unsupported group extensions are disallowed."));
                        }
                    }
                    let res = self.parse_alt()?;
                    if self.pos >= self.b.len() || self.b[self.pos] != b')' {
                        return Err(ACTPError::compile("INVALID_REGEX", "Unmatched '(' in regex."));
                    }
                    self.pos += 1;
                    self.depth -= 1;
                    Ok(res)
                }
                b'[' => {
                    if self.pos < self.b.len() && self.b[self.pos] == b'^' {
                        self.pos += 1;
                    }
                    let mut first = true;
                    while self.pos < self.b.len() {
                        let c = self.b[self.pos];
                        if c == b']' && !first {
                            self.pos += 1;
                            self.add_cost(2, 0)?;
                            return Ok((2, 0));
                        }
                        first = false;
                        self.pos += 1;
                        if c == b'\\' && self.pos < self.b.len() {
                            self.pos += 1;
                        }
                    }
                    Err(ACTPError::compile("INVALID_REGEX", "Unterminated character class '['."))
                }
                b'\\' => {
                    if self.pos >= self.b.len() {
                        return Err(ACTPError::compile("INVALID_REGEX", "Trailing backslash in regex."));
                    }
                    self.pos += 1;
                    self.add_cost(2, 0)?;
                    Ok((2, 0))
                }
                _ => {
                    self.add_cost(2, 0)?;
                    Ok((2, 0))
                }
            }
        }
    }
    let mut p = BudgetParser {
        b: pattern.as_bytes(),
        pos: 0,
        depth: 0,
        total_states: 0,
        total_eps: 0,
    };
    let _ = p.parse_alt()?;
    Ok((p.total_states, p.total_eps))
}

/// Validate regex statically with State-Budgeted Thompson NFA limits (<=512 states, <=1024 epsilons)
/// and compile under Rust's guaranteed linear-time `regex` crate.
pub fn validate_safe_regex(pattern: &str) -> ACTPResult<regex::Regex> {
    if pattern.len() > MAX_REGEX_PATTERN_CHARS {
        return Err(ACTPError::compile(
            "UNSAFE_REGEX",
            format!("Regex pattern exceeds {MAX_REGEX_PATTERN_CHARS}-character safety limit."),
        ));
    }
    // Disallow non-regular constructs explicitly (Rust regex crate also rejects backrefs/lookarounds)
    if pattern.contains("(?=")
        || pattern.contains("(?!")
        || pattern.contains("(?<=")
        || pattern.contains("(?<!")
    {
        return Err(ACTPError::compile(
            "UNSAFE_REGEX",
            "Lookaround assertions are disallowed.",
        ));
    }
    let bytes = pattern.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'\\' && bytes[i + 1].is_ascii_digit() && bytes[i + 1] != b'0' {
            return Err(ACTPError::compile(
                "UNSAFE_REGEX",
                "Backreferences are disallowed.",
            ));
        }
    }
    // Pre-allocation NFA state & epsilon budget enforcement (parity with Python ACTP v1.1.0)
    check_nfa_budget(pattern)?;
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| ACTPError::compile("INVALID_REGEX", format!("Invalid linear regex: {e}")))
}

/// Strict safe template renderer: only simple `{ident}` placeholders, no attribute/index traversal,
/// max 32 placeholders, max 64 KB output.
pub fn safe_template_render(fmt: &str, values: &HashMap<String, String>) -> ACTPResult<String> {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    let mut placeholders = 0usize;

    while let Some(ch) = chars.next() {
        if ch == '{' {
            let mut key = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '}' {
                    closed = true;
                    break;
                }
                if c == '{' {
                    return Err(ACTPError::compile(
                        "TEMPLATE_TRAVERSAL",
                        "Nested braces are disallowed in template().",
                    ));
                }
                key.push(c);
            }
            if !closed {
                return Err(ACTPError::compile(
                    "TEMPLATE_TRAVERSAL",
                    "Unterminated '{' in template().",
                ));
            }
            placeholders += 1;
            if placeholders > MAX_TEMPLATE_PLACEHOLDERS {
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!("template() exceeds max {MAX_TEMPLATE_PLACEHOLDERS} placeholders."),
                ));
            }
            if key.is_empty()
                || !key
                    .chars()
                    .enumerate()
                    .all(|(i, c)| (i == 0 && (c.is_ascii_alphabetic() || c == '_')) || (i > 0 && (c.is_ascii_alphanumeric() || c == '_')))
            {
                return Err(ACTPError::compile(
                    "TEMPLATE_TRAVERSAL",
                    format!("Invalid or traversal placeholder '{{{key}}}' rejected."),
                ));
            }
            let val = values.get(&key).map(|s| s.as_str()).unwrap_or("");
            if out.len() + val.len() > MAX_TEMPLATE_OUTPUT_CHARS {
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!("template() output exceeds {MAX_TEMPLATE_OUTPUT_CHARS} characters."),
                ));
            }
            out.push_str(val);
        } else if ch == '}' {
            return Err(ACTPError::compile(
                "TEMPLATE_TRAVERSAL",
                "Unmatched '}' in template().",
            ));
        } else {
            if out.len() + ch.len_utf8() > MAX_TEMPLATE_OUTPUT_CHARS {
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!("template() output exceeds {MAX_TEMPLATE_OUTPUT_CHARS} characters."),
                ));
            }
            out.push(ch);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Dot,
    Pipe,
    Semi,
    Newline,
    Eq,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Eof,
}

fn tokenize(src: &str) -> ACTPResult<Vec<Tok>> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\n' => {
                out.push(Tok::Newline);
                i += 1;
            }
            ';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            '{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            '}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            ':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            '.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            '|' => {
                out.push(Tok::Pipe);
                i += 1;
            }
            '=' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Tok::EqEq);
                    i += 2;
                } else {
                    out.push(Tok::Eq);
                    i += 1;
                }
            }
            '!' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Tok::Ne);
                    i += 2;
                } else {
                    return Err(ACTPError::compile("COMPILE_ERROR", "Unexpected '!' token."));
                }
            }
            '<' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Tok::Le);
                    i += 2;
                } else {
                    out.push(Tok::Lt);
                    i += 1;
                }
            }
            '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Tok::Ge);
                    i += 2;
                } else {
                    out.push(Tok::Gt);
                    i += 1;
                }
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < chars.len() {
                        let nxt = chars[i + 1];
                        match nxt {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            other => {
                                s.push('\\');
                                s.push(other);
                            }
                        }
                        i += 2;
                    } else if ch == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        s.push(ch);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ACTPError::compile("COMPILE_ERROR", "Unterminated string literal."));
                }
                out.push(Tok::Str(s));
            }
            c if c.is_ascii_digit() || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) => {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                let mut is_float = false;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    if chars[i] == '.' {
                        is_float = true;
                    }
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                if is_float {
                    let v: f64 = raw
                        .parse()
                        .map_err(|_| ACTPError::compile("COMPILE_ERROR", format!("Invalid float: {raw}")))?;
                    out.push(Tok::Float(v));
                } else {
                    let v: i64 = raw
                        .parse()
                        .map_err(|_| ACTPError::compile("COMPILE_ERROR", format!("Invalid int: {raw}")))?;
                    out.push(Tok::Int(v));
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                if ident.starts_with("__") || BANNED_IDENTS.contains(&ident.as_str()) {
                    return Err(ACTPError::compile(
                        "AST_SANDBOX_VIOLATION",
                        format!("Disallowed identifier '{ident}' in ACTP-IR."),
                    ));
                }
                if matches!(ident.as_str(), "import" | "from" | "def" | "class" | "lambda" | "while" | "for" | "with" | "try" | "raise" | "del" | "global" | "nonlocal") {
                    return Err(ACTPError::compile(
                        "AST_SANDBOX_VIOLATION",
                        format!("Disallowed keyword '{ident}' in ACTP-IR."),
                    ));
                }
                out.push(Tok::Ident(ident));
            }
            other => {
                return Err(ACTPError::compile(
                    "AST_SANDBOX_VIOLATION",
                    format!("Disallowed character '{other}' in ACTP-IR."),
                ));
            }
        }
    }
    out.push(Tok::Eof);
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    nodes: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0, nodes: 0 }
    }

    fn bump_node(&mut self, depth: usize) -> ACTPResult<()> {
        if depth > MAX_AST_DEPTH {
            return Err(ACTPError::compile(
                "AST_DEPTH_EXCEEDED",
                format!("AST nesting depth exceeds limit ({MAX_AST_DEPTH})."),
            ));
        }
        self.nodes += 1;
        if self.nodes > MAX_AST_NODES {
            return Err(ACTPError::compile(
                "AST_NODE_LIMIT_EXCEEDED",
                format!("AST node count exceeds limit ({MAX_AST_NODES})."),
            ));
        }
        Ok(())
    }

    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn peek_n(&self, offset: usize) -> &Tok {
        self.toks.get(self.pos + offset).unwrap_or(&Tok::Eof)
    }

    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: Tok) -> ACTPResult<()> {
        let got = self.next();
        if got != expected {
            return Err(ACTPError::compile(
                "COMPILE_ERROR",
                format!("Expected {expected:?}, got {got:?}."),
            ));
        }
        Ok(())
    }

    fn skip_seps(&mut self) {
        while matches!(self.peek(), Tok::Newline | Tok::Semi) {
            self.next();
        }
    }

    fn parse_plan(&mut self) -> ACTPResult<Plan> {
        let mut steps = Vec::new();
        self.skip_seps();
        while *self.peek() != Tok::Eof {
            if steps.len() >= MAX_PLAN_STEPS {
                return Err(ACTPError::compile(
                    "BUDGET_EXCEEDED",
                    format!("Plan exceeds max {MAX_PLAN_STEPS} statements."),
                ));
            }
            let stmt = self.parse_stmt()?;
            steps.push(stmt);
            self.skip_seps();
        }
        if steps.is_empty() {
            return Err(ACTPError::compile("COMPILE_ERROR", "Empty ACTP-IR plan."));
        }
        // Universal ergonomics: if a plan ends with an assignment (either an implicit bare
        // expression `_expr` or a named variable like `r = desktop.click(...)`), automatically
        // return its value so plans never fail solely due to a missing trailing `return`.
        if let Some(Stmt::Assign { name, .. }) = steps.last() {
            if name == "_expr" {
                if let Some(Stmt::Assign { expr, .. }) = steps.pop() {
                    steps.push(Stmt::Return(expr));
                }
            } else {
                let last_name = name.clone();
                steps.push(Stmt::Return(Expr::Var(last_name)));
            }
        }
        Ok(Plan { steps })
    }

    fn parse_stmt(&mut self) -> ACTPResult<Stmt> {
        self.bump_node(1)?;
        match self.peek().clone() {
            Tok::Ident(ref s) if s == "return" => {
                self.next();
                let expr = self.parse_expr(1)?;
                Ok(Stmt::Return(expr))
            }
            Tok::Ident(name) if *self.peek_n(1) == Tok::Eq => {
                self.next();
                self.next();
                let expr = self.parse_expr(1)?;
                Ok(Stmt::Assign { name, expr })
            }
            _ => {
                let expr = self.parse_expr(1)?;
                Ok(Stmt::Assign {
                    name: "_expr".to_string(),
                    expr,
                })
            }
        }
    }

    fn parse_expr(&mut self, depth: usize) -> ACTPResult<Expr> {
        self.bump_node(depth)?;
        let mut expr = self.parse_primary(depth + 1)?;
        while *self.peek() == Tok::Pipe {
            self.next();
            let op = self.parse_pipe_op(depth + 1)?;
            expr = Expr::Pipe {
                input: Box::new(expr),
                op,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> ACTPResult<Expr> {
        self.bump_node(depth)?;
        match self.peek().clone() {
            Tok::Str(s) => {
                self.next();
                Ok(Expr::Literal(Value::String(s)))
            }
            Tok::Int(n) => {
                self.next();
                Ok(Expr::Literal(Value::Number(n.into())))
            }
            Tok::Float(f) => {
                self.next();
                let num = serde_json::Number::from_f64(f)
                    .ok_or_else(|| ACTPError::compile("COMPILE_ERROR", "Non-finite float."))?;
                Ok(Expr::Literal(Value::Number(num)))
            }
            Tok::LBracket => Ok(Expr::Literal(self.parse_json_value(depth + 1)?)),
            Tok::LBrace => Ok(Expr::Literal(self.parse_json_value(depth + 1)?)),
            Tok::LParen => {
                self.next();
                let inner = self.parse_expr(depth + 1)?;
                self.expect(Tok::RParen)?;
                Ok(inner)
            }
            Tok::Ident(ident) => {
                if ident == "True" || ident == "true" {
                    self.next();
                    return Ok(Expr::Literal(Value::Bool(true)));
                }
                if ident == "False" || ident == "false" {
                    self.next();
                    return Ok(Expr::Literal(Value::Bool(false)));
                }
                if ident == "None" || ident == "null" {
                    self.next();
                    return Ok(Expr::Literal(Value::Null));
                }
                if ident == "branch" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let cond = self.parse_expr(depth + 1)?;
                    self.expect(Tok::Comma)?;
                    let then_expr = self.parse_expr(depth + 1)?;
                    self.expect(Tok::Comma)?;
                    let else_expr = self.parse_expr(depth + 1)?;
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::Branch {
                        cond: Box::new(cond),
                        then_expr: Box::new(then_expr),
                        else_expr: Box::new(else_expr),
                    });
                }
                if ident == "converge" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let init = self.parse_expr(depth + 1)?;
                    self.expect(Tok::Comma)?;
                    let max_steps = match self.next() {
                        Tok::Int(n) if n >= 1 && n <= 256 => n as usize,
                        _ => {
                            return Err(ACTPError::compile(
                                "COMPILE_ERROR",
                                "converge() max_steps must be integer in 1..=256.",
                            ))
                        }
                    };
                    self.expect(Tok::Comma)?;
                    let ns = match self.next() {
                        Tok::Ident(s) => s,
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "Expected tool namespace in converge().")),
                    };
                    self.expect(Tok::Dot)?;
                    let tool_name = match self.next() {
                        Tok::Ident(s) => s,
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "Expected tool name in converge().")),
                    };
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::Converge {
                        init: Box::new(init),
                        max_steps,
                        tool_ns: ns,
                        tool_name,
                    });
                }
                if ident == "q_extract" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let target = self.parse_expr(depth + 1)?;
                    self.expect(Tok::Comma)?;
                    let schema = self.parse_json_value(depth + 1)?;
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::QExtract {
                        target: Box::new(target),
                        schema,
                    });
                }
                if ident == "get" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let target = self.parse_expr(depth + 1)?;
                    self.expect(Tok::Comma)?;
                    let key = match self.next() {
                        Tok::Str(k) if !k.is_empty() && !k.starts_with("__") => k,
                        Tok::Str(k) => {
                            return Err(ACTPError::compile(
                                "AST_SANDBOX_VIOLATION",
                                format!("Disallowed key '{k}' in get()."),
                            ))
                        }
                        _ => {
                            return Err(ACTPError::compile(
                                "COMPILE_ERROR",
                                "get(obj, 'key') requires a string literal key.",
                            ))
                        }
                    };
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::GetField {
                        target: Box::new(target),
                        key,
                    });
                }
                if ident == "cap" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let handle_ref = match self.next() {
                        Tok::Str(s) => s,
                        _ => {
                            return Err(ACTPError::compile(
                                "COMPILE_ERROR",
                                "cap() requires a string literal handle or session register alias.",
                            ))
                        }
                    };
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::Cap(handle_ref));
                }
                if ident == "template" && *self.peek_n(1) == Tok::LParen {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let fmt = match self.next() {
                        Tok::Str(s) => s,
                        _ => {
                            return Err(ACTPError::compile(
                                "COMPILE_ERROR",
                                "template() first argument must be a string literal.",
                            ))
                        }
                    };
                    // Validate template syntax at compile time
                    safe_template_render(&fmt, &HashMap::new())?;
                    let mut kwargs = Vec::new();
                    let mut seen_kw = std::collections::HashSet::new();
                    while *self.peek() == Tok::Comma {
                        self.next();
                        if *self.peek() == Tok::RParen {
                            break;
                        }
                        let k = match self.next() {
                            Tok::Ident(s) => s,
                            _ => return Err(ACTPError::compile("COMPILE_ERROR", "Expected keyword arg name in template().")),
                        };
                        if !seen_kw.insert(k.clone()) {
                            return Err(ACTPError::compile("COMPILE_ERROR", format!("Duplicate keyword argument '{k}' in template().")));
                        }
                        self.expect(Tok::Eq)?;
                        let v = self.parse_expr(depth + 1)?;
                        kwargs.push((k, v));
                    }
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::Template { fmt, kwargs });
                }
                if *self.peek_n(1) == Tok::Dot {
                    self.next(); // ns
                    self.expect(Tok::Dot)?;
                    let tool = match self.next() {
                        Tok::Ident(t) => t,
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "Expected tool name after '.'.")),
                    };
                    self.expect(Tok::LParen)?;
                    let mut kwargs = Vec::new();
                    let mut seen_kw = std::collections::HashSet::new();
                    while *self.peek() != Tok::RParen {
                        let k = match self.next() {
                            Tok::Ident(s) => s,
                            _ => return Err(ACTPError::compile("COMPILE_ERROR", "Tool arguments must be keyword arguments (k=v).")),
                        };
                        if !seen_kw.insert(k.clone()) {
                            return Err(ACTPError::compile("COMPILE_ERROR", format!("Duplicate keyword argument '{k}' in tool call.")));
                        }
                        self.expect(Tok::Eq)?;
                        let v = self.parse_expr(depth + 1)?;
                        kwargs.push((k, v));
                        if *self.peek() == Tok::Comma {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    self.expect(Tok::RParen)?;
                    return Ok(Expr::ToolCall {
                        namespace: ident,
                        tool,
                        kwargs,
                    });
                }
                self.next();
                Ok(Expr::Var(ident))
            }
            other => Err(ACTPError::compile(
                "COMPILE_ERROR",
                format!("Unexpected token in expression: {other:?}."),
            )),
        }
    }

    fn parse_pipe_op(&mut self, depth: usize) -> ACTPResult<PipeOp> {
        self.bump_node(depth)?;
        let op_name = match self.next() {
            Tok::Ident(s) => s,
            other => {
                return Err(ACTPError::compile(
                    "COMPILE_ERROR",
                    format!("Expected pipe operator name, got {other:?}."),
                ))
            }
        };
        self.expect(Tok::LParen)?;
        let op = match op_name.as_str() {
            "filter" => {
                let pred = self.parse_pred_or(depth + 1)?;
                PipeOp::Filter(pred)
            }
            "select" => {
                let mut fields = Vec::new();
                while *self.peek() != Tok::RParen {
                    match self.next() {
                        Tok::Str(f) => fields.push(f),
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "select() expects string field names.")),
                    }
                    if *self.peek() == Tok::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                PipeOp::Select(fields)
            }
            "count" => PipeOp::Count,
            "group_count" => {
                let field = match self.next() {
                    Tok::Str(f) => f,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "group_count() expects string field name.")),
                };
                PipeOp::GroupCount(field)
            }
            "sort" => {
                let field = match self.next() {
                    Tok::Str(f) => f,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "sort() expects string field name.")),
                };
                let mut descending = false;
                if *self.peek() == Tok::Comma {
                    self.next();
                    if let Tok::Ident(k) = self.next() {
                        if k == "desc" || k == "reverse" {
                            self.expect(Tok::Eq)?;
                            if let Tok::Ident(b) = self.next() {
                                descending = b == "True" || b == "true";
                            }
                        }
                    }
                }
                PipeOp::Sort { field, descending }
            }
            "limit" | "take" | "head" => {
                let n = match self.next() {
                    Tok::Int(v) if v >= 0 => v as usize,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "limit() expects non-negative integer.")),
                };
                PipeOp::Limit(n)
            }
            "slice" => {
                let first = match self.next() {
                    Tok::Int(v) if v >= 0 => v as usize,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "slice() expects non-negative integer(s): slice(n) or slice(start, end).")),
                };
                if *self.peek() == Tok::Comma {
                    self.next();
                    let second = match self.next() {
                        Tok::Int(v) if v >= 0 => v as usize,
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "slice(start, end) end must be a non-negative integer.")),
                    };
                    PipeOp::Slice {
                        start: first,
                        end: Some(second),
                    }
                } else {
                    PipeOp::Slice {
                        start: 0,
                        end: Some(first),
                    }
                }
            }
            "first" => PipeOp::First,
            "join" => {
                let right_var = match self.next() {
                    Tok::Ident(v) => v,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "join() first arg must be variable name.")),
                };
                self.expect(Tok::Comma)?;
                // Allow either join(b, "id") or join(b, on="id")
                let on_field = match self.next() {
                    Tok::Str(f) => f,
                    Tok::Ident(k) if k == "on" => {
                        self.expect(Tok::Eq)?;
                        match self.next() {
                            Tok::Str(f) => f,
                            _ => return Err(ACTPError::compile("COMPILE_ERROR", "join(on=...) expects string field.")),
                        }
                    }
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "join() expects join key field string.")),
                };
                PipeOp::Join { right_var, on_field }
            }
            "map_template" => {
                let fmt = match self.next() {
                    Tok::Str(f) => f,
                    _ => return Err(ACTPError::compile("COMPILE_ERROR", "map_template() expects string template.")),
                };
                safe_template_render(&fmt, &HashMap::new())?;
                PipeOp::MapTemplate(fmt)
            }
            other => {
                return Err(ACTPError::compile(
                    "AST_SANDBOX_VIOLATION",
                    format!("Unknown or disallowed pipe operator '{other}'."),
                ))
            }
        };
        self.expect(Tok::RParen)?;
        Ok(op)
    }

    fn parse_pred_or(&mut self, depth: usize) -> ACTPResult<Pred> {
        let mut lhs = self.parse_pred_and(depth + 1)?;
        while matches!(self.peek(), Tok::Ident(s) if s == "or") {
            self.next();
            let rhs = self.parse_pred_and(depth + 1)?;
            lhs = Pred::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_pred_and(&mut self, depth: usize) -> ACTPResult<Pred> {
        let mut lhs = self.parse_pred_not(depth + 1)?;
        while matches!(self.peek(), Tok::Ident(s) if s == "and") {
            self.next();
            let rhs = self.parse_pred_not(depth + 1)?;
            lhs = Pred::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_pred_not(&mut self, depth: usize) -> ACTPResult<Pred> {
        if matches!(self.peek(), Tok::Ident(s) if s == "not") {
            self.next();
            let inner = self.parse_pred_not(depth + 1)?;
            return Ok(Pred::Not(Box::new(inner)));
        }
        self.parse_pred_atom(depth + 1)
    }

    fn parse_pred_atom(&mut self, depth: usize) -> ACTPResult<Pred> {
        self.bump_node(depth)?;
        if *self.peek() == Tok::LParen {
            self.next();
            let inner = self.parse_pred_or(depth + 1)?;
            self.expect(Tok::RParen)?;
            return Ok(inner);
        }
        let field = match self.next() {
            Tok::Ident(s) => s,
            other => {
                return Err(ACTPError::compile(
                    "COMPILE_ERROR",
                    format!("Expected field or regex() in predicate, got {other:?}."),
                ))
            }
        };
        if field == "regex" && *self.peek() == Tok::LParen {
            self.next();
            let target_field = match self.next() {
                Tok::Ident(s) | Tok::Str(s) => s,
                _ => return Err(ACTPError::compile("COMPILE_ERROR", "regex() expects field name.")),
            };
            self.expect(Tok::Comma)?;
            let pattern = match self.next() {
                Tok::Str(p) => p,
                _ => return Err(ACTPError::compile("COMPILE_ERROR", "regex() expects pattern string literal.")),
            };
            self.expect(Tok::RParen)?;
            // Validate & compile on linear-time Rust regex engine at compile time
            validate_safe_regex(&pattern)?;
            return Ok(Pred::Regex {
                field: target_field,
                pattern,
            });
        }
        let op = match self.next() {
            Tok::EqEq => CmpOp::Eq,
            Tok::Ne => CmpOp::Ne,
            Tok::Lt => CmpOp::Lt,
            Tok::Le => CmpOp::Le,
            Tok::Gt => CmpOp::Gt,
            Tok::Ge => CmpOp::Ge,
            Tok::Ident(ref s) if s == "in" => CmpOp::In,
            Tok::Ident(ref s) if s == "not" => {
                if matches!(self.next(), Tok::Ident(ref s2) if s2 == "in") {
                    CmpOp::NotIn
                } else {
                    return Err(ACTPError::compile("COMPILE_ERROR", "Expected 'in' after 'not'."));
                }
            }
            other => {
                return Err(ACTPError::compile(
                    "COMPILE_ERROR",
                    format!("Expected comparison operator, got {other:?}."),
                ))
            }
        };
        let value = self.parse_json_value(depth + 1)?;
        Ok(Pred::Compare { field, op, value })
    }

    fn parse_json_value(&mut self, depth: usize) -> ACTPResult<Value> {
        self.bump_node(depth)?;
        match self.next() {
            Tok::Str(s) => Ok(Value::String(s)),
            Tok::Int(n) => Ok(Value::Number(n.into())),
            Tok::Float(f) => {
                let num = serde_json::Number::from_f64(f)
                    .ok_or_else(|| ACTPError::compile("COMPILE_ERROR", "Non-finite float."))?;
                Ok(Value::Number(num))
            }
            Tok::Ident(s) if s == "True" || s == "true" => Ok(Value::Bool(true)),
            Tok::Ident(s) if s == "False" || s == "false" => Ok(Value::Bool(false)),
            Tok::Ident(s) if s == "None" || s == "null" => Ok(Value::Null),
            Tok::LBracket => {
                let mut arr = Vec::new();
                while *self.peek() != Tok::RBracket {
                    arr.push(self.parse_json_value(depth + 1)?);
                    if *self.peek() == Tok::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Tok::RBracket)?;
                Ok(Value::Array(arr))
            }
            Tok::LBrace => {
                let mut map = Map::new();
                while *self.peek() != Tok::RBrace {
                    let k = match self.next() {
                        Tok::Str(s) => s,
                        _ => return Err(ACTPError::compile("COMPILE_ERROR", "Dict keys must be string literals.")),
                    };
                    self.expect(Tok::Colon)?;
                    let v = self.parse_json_value(depth + 1)?;
                    map.insert(k, v);
                    if *self.peek() == Tok::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Tok::RBrace)?;
                Ok(Value::Object(map))
            }
            other => Err(ACTPError::compile(
                "COMPILE_ERROR",
                format!("Expected literal value, got {other:?}."),
            )),
        }
    }
}

pub fn compile_plan(src: &str) -> ACTPResult<Plan> {
    let toks = tokenize(src)?;
    let mut parser = Parser::new(toks);
    parser.parse_plan()
}
