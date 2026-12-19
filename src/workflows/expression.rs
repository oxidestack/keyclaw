//! The boolean condition expressions of workflows (`on`, `if`, `cancel-in-progress`, `restart-in-progress`): the
//! ANTLR grammar `BooleanConditionLexer.g4` / `BooleanConditionParser.g4` (model/jpa, 26.5.3) and
//! `EvaluatorUtils.createEvaluatorContext`'s error text.
//!
//! Lexer: `or`, `and`, `not` in any case, `Identifier : [\p{L}_][\p{L}0-9_/-]*` (longest match, keywords win ties),
//! parentheses, whitespace skipped; characters no rule matches are dropped (ANTLR's lexer reports them on stderr,
//! not to the parser's listener, so they never fail an expression). After an identifier followed by `(`, the parser's
//! action switches the lexer to `PARAM_MODE`, where the parameter text runs to the first `)` not escaped by `\`.
//!
//! Parser (`expression : expression OR andExpression | andExpression` and so on): a recursive descent with ANTLR's
//! default error strategy for the cases the grammar meets: a missing `)` at the end ("missing RPAREN at '<EOF>'"), a
//! token where an operand is expected ("mismatched input 'x' expecting {NOT, Identifier, '('}", or "extraneous
//! input" when the token after it would do), and trailing input after a complete expression.

/// A parsed expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// A condition call: its name and its parameter (`None` without parentheses or with empty ones), escapes removed.
    Call(String, Option<String>),
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Or,
    And,
    Not,
    Ident(String),
    LParen,
    RParen,
    Param(String),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    text: String,
    /// 0-based character position in the line (ANTLR's `charPositionInLine`).
    column: usize,
    line: usize,
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_ident_part(c: char) -> bool {
    c.is_alphabetic() || c.is_ascii_digit() || matches!(c, '_' | '/' | '-')
}

struct Lexer {
    chars: Vec<char>,
    i: usize,
    line: usize,
    column: usize,
    param_mode: bool,
}

impl Lexer {
    fn advance(&mut self) -> char {
        let c = self.chars[self.i];
        self.i += 1;
        if c == '\n' {
            self.line += 1;
            self.column = 0;
        } else {
            self.column += 1;
        }
        c
    }

    fn next(&mut self) -> Token {
        if self.param_mode {
            let (line, column) = (self.line, self.column);
            if self.i >= self.chars.len() {
                return Token {
                    kind: Kind::Eof,
                    text: "<EOF>".into(),
                    line,
                    column,
                };
            }
            if self.chars[self.i] == ')' {
                self.advance();
                self.param_mode = false;
                return Token {
                    kind: Kind::RParen,
                    text: ")".into(),
                    line,
                    column,
                };
            }
            let mut text = String::new();
            while self.i < self.chars.len() {
                let c = self.chars[self.i];
                if c == '\\' && self.i + 1 < self.chars.len() {
                    text.push(self.advance());
                    text.push(self.advance());
                    continue;
                }
                if c == ')' || c == '\\' {
                    // A lone trailing backslash matches no rule: dropped, as the default mode drops strays.
                    if c == '\\' {
                        self.advance();
                        continue;
                    }
                    break;
                }
                text.push(self.advance());
            }
            return Token {
                kind: Kind::Param(text.clone()),
                text,
                line,
                column,
            };
        }
        loop {
            if self.i >= self.chars.len() {
                return Token {
                    kind: Kind::Eof,
                    text: "<EOF>".into(),
                    line: self.line,
                    column: self.column,
                };
            }
            let c = self.chars[self.i];
            let (line, column) = (self.line, self.column);
            match c {
                ' ' | '\t' | '\r' | '\n' => {
                    self.advance();
                }
                '(' => {
                    self.advance();
                    return Token {
                        kind: Kind::LParen,
                        text: "(".into(),
                        line,
                        column,
                    };
                }
                ')' => {
                    self.advance();
                    return Token {
                        kind: Kind::RParen,
                        text: ")".into(),
                        line,
                        column,
                    };
                }
                c if is_ident_start(c) => {
                    let mut text = String::new();
                    while self.i < self.chars.len() && is_ident_part(self.chars[self.i]) {
                        text.push(self.advance());
                    }
                    let kind = match text.to_ascii_lowercase().as_str() {
                        "or" if text.len() == 2 => Kind::Or,
                        "and" if text.len() == 3 => Kind::And,
                        "not" if text.len() == 3 => Kind::Not,
                        _ => Kind::Ident(text.clone()),
                    };
                    return Token {
                        kind,
                        text,
                        line,
                        column,
                    };
                }
                _ => {
                    // token recognition error: reported by the lexer's console listener, the character is skipped.
                    self.advance();
                }
            }
        }
    }
}

/// Why an expression does not parse: ANTLR's syntax errors, in order, as `line L:C - message`.
#[derive(Debug, Clone, PartialEq)]
pub struct Errors(pub Vec<String>);

struct Parser {
    lexer: Lexer,
    /// Tokens lexed so far that the parser has not consumed (ANTLR's buffered lookahead).
    ahead: Vec<Token>,
    errors: Vec<String>,
    /// `DefaultErrorStrategy.errorRecoveryMode`: after an error, further errors are not reported until a token is
    /// matched.
    recovering: bool,
    /// Open parentheses: inside them `)` follows an operand (the recovery set of `consumeUntil`).
    depth: usize,
}

const OPERAND: &str = "{NOT, Identifier, '('}";

fn display(t: &Token) -> String {
    match t.kind {
        Kind::Eof => "'<EOF>'".into(),
        _ => format!(
            "'{}'",
            t.text
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t")
        ),
    }
}

impl Parser {
    fn la(&mut self, n: usize) -> Token {
        while self.ahead.len() < n {
            let t = self.lexer.next();
            self.ahead.push(t);
        }
        self.ahead[n - 1].clone()
    }

    fn consume(&mut self) -> Token {
        self.la(1);
        self.ahead.remove(0)
    }

    /// A token matched where the grammar expects it (`reportMatch` ends the recovery mode).
    fn matched(&mut self) -> Token {
        self.recovering = false;
        self.consume()
    }

    fn error(&mut self, t: &Token, message: String) {
        if self.recovering {
            return;
        }
        self.recovering = true;
        self.errors
            .push(format!("Error at line {}:{} - {message}", t.line, t.column));
    }

    fn starts_operand(k: &Kind) -> bool {
        matches!(k, Kind::Not | Kind::Ident(_) | Kind::LParen)
    }

    /// `expression : expression OR andExpression | andExpression`.
    fn expression(&mut self) -> Option<Expr> {
        let mut left = self.and_expression()?;
        while self.la(1).kind == Kind::Or {
            self.matched();
            let right = self.and_expression()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn and_expression(&mut self) -> Option<Expr> {
        let mut left = self.not_expression()?;
        while self.la(1).kind == Kind::And {
            self.matched();
            let right = self.not_expression()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn not_expression(&mut self) -> Option<Expr> {
        if self.la(1).kind == Kind::Not {
            self.matched();
            let inner = self.not_expression()?;
            return Some(Expr::Not(Box::new(inner)));
        }
        self.atom()
    }

    fn atom(&mut self) -> Option<Expr> {
        let t = self.la(1);
        match t.kind {
            Kind::LParen => {
                self.matched();
                self.depth += 1;
                let e = self.expression();
                self.match_rparen();
                self.depth -= 1;
                e
            }
            Kind::Ident(name) => {
                let next = self.la(2);
                self.matched();
                if next.kind != Kind::LParen {
                    return Some(Expr::Call(name, None));
                }
                // `{ pushMode(PARAM_MODE); }` runs once the identifier is matched; `(` is already buffered.
                self.lexer.param_mode = true;
                self.matched();
                let param = match self.la(1).kind {
                    Kind::Param(text) => {
                        self.matched();
                        Some(unescape(&text))
                    }
                    _ => None,
                };
                self.match_rparen();
                Some(Expr::Call(name, param))
            }
            _ => {
                // Single-token deletion: when the token after this one starts an operand, the extra token is
                // reported and skipped.
                let after = self.la(2);
                if t.kind != Kind::Eof && Self::starts_operand(&after.kind) {
                    self.error(
                        &t,
                        format!("extraneous input {} expecting {OPERAND}", display(&t)),
                    );
                    self.consume();
                    return self.atom();
                }
                self.error(
                    &t,
                    format!("mismatched input {} expecting {OPERAND}", display(&t)),
                );
                // `recover`: consume until a token that can follow an operand here, then go on without a value.
                loop {
                    let k = self.la(1).kind;
                    if matches!(k, Kind::Eof | Kind::Or | Kind::And)
                        || (k == Kind::RParen && self.depth > 0)
                    {
                        break;
                    }
                    self.consume();
                }
                Some(Expr::Call(String::new(), None))
            }
        }
    }

    fn match_rparen(&mut self) {
        let t = self.la(1);
        if t.kind == Kind::RParen {
            self.matched();
            return;
        }
        if t.kind == Kind::Eof {
            self.error(&t, "missing RPAREN at '<EOF>'".into());
            return;
        }
        let after = self.la(2);
        if after.kind == Kind::RParen {
            self.error(
                &t,
                format!("extraneous input {} expecting RPAREN", display(&t)),
            );
            self.consume();
            self.matched();
            return;
        }
        self.error(&t, format!("missing RPAREN at {}", display(&t)));
    }

    /// `evaluator : expression EOF`.
    fn evaluator(&mut self) -> Option<Expr> {
        let e = self.expression();
        let t = self.la(1);
        if t.kind != Kind::Eof {
            let after = self.la(2);
            if after.kind == Kind::Eof {
                self.error(
                    &t,
                    format!("extraneous input {} expecting <EOF>", display(&t)),
                );
            } else {
                self.error(
                    &t,
                    format!(
                        "mismatched input {} expecting {{<EOF>, OR, AND}}",
                        display(&t)
                    ),
                );
            }
        }
        e
    }
}

/// `AbstractBooleanEvaluator.unEscapeParameter`: `\)` then `\\`.
fn unescape(raw: &str) -> String {
    raw.replace("\\)", ")").replace("\\\\", "\\")
}

/// `EvaluatorUtils.createEvaluatorContext(expression)`.
pub fn parse(expression: &str) -> Result<Expr, Errors> {
    let mut p = Parser {
        lexer: Lexer {
            chars: expression.chars().collect(),
            i: 0,
            line: 1,
            column: 0,
            param_mode: false,
        },
        ahead: Vec::new(),
        errors: Vec::new(),
        recovering: false,
        depth: 0,
    };
    let e = p.evaluator();
    match e {
        Some(e) if p.errors.is_empty() => Ok(e),
        _ => Err(Errors(p.errors)),
    }
}

impl Errors {
    /// The `WorkflowInvalidStateException` message (`System.lineSeparator()` is `\n` on the image).
    pub fn message(&self, expression: &str) -> String {
        let details: Vec<String> = self.0.iter().map(|e| format!("- {e}")).collect();
        format!(
            "Invalid expression: {expression}\nError details:\n{}",
            details.join("\n")
        )
    }
}

impl Expr {
    /// `ConditionNameCollector`: the condition names in document order.
    pub fn names(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.collect(&mut out);
        out
    }

    fn collect(&self, out: &mut Vec<String>) {
        match self {
            Expr::Or(a, b) | Expr::And(a, b) => {
                a.collect(out);
                b.collect(out);
            }
            Expr::Not(a) => a.collect(out),
            Expr::Call(n, _) => out.push(n.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(e: &str) -> String {
        parse(e).unwrap_err().message(e)
    }

    #[test]
    fn oracle_error_messages() {
        let cases = [
            (
                "has-role(",
                "- Error at line 1:9 - missing RPAREN at '<EOF>'",
            ),
            (
                "has-role(a",
                "- Error at line 1:10 - missing RPAREN at '<EOF>'",
            ),
            (
                "(",
                "- Error at line 1:1 - mismatched input '<EOF>' expecting {NOT, Identifier, '('}",
            ),
            (
                ")",
                "- Error at line 1:0 - mismatched input ')' expecting {NOT, Identifier, '('}",
            ),
            (
                "has-role(a) has-role(b)",
                "- Error at line 1:12 - mismatched input 'has-role' expecting {<EOF>, OR, AND}",
            ),
            (
                "has-role(a) or",
                "- Error at line 1:14 - mismatched input '<EOF>' expecting {NOT, Identifier, '('}",
            ),
            (
                "not",
                "- Error at line 1:3 - mismatched input '<EOF>' expecting {NOT, Identifier, '('}",
            ),
            (
                "((has-role(a))",
                "- Error at line 1:14 - missing RPAREN at '<EOF>'",
            ),
            (
                "has-role(a))",
                "- Error at line 1:11 - extraneous input ')' expecting <EOF>",
            ),
            (
                "has-role(a)(b)",
                "- Error at line 1:11 - mismatched input '(' expecting {<EOF>, OR, AND}",
            ),
            (
                "a and or b",
                "- Error at line 1:6 - extraneous input 'or' expecting {NOT, Identifier, '('}",
            ),
            (
                "x y",
                "- Error at line 1:2 - extraneous input 'y' expecting <EOF>",
            ),
            (
                "and",
                "- Error at line 1:0 - mismatched input 'and' expecting {NOT, Identifier, '('}\n\
                 - Error at line 1:3 - mismatched input '<EOF>' expecting {NOT, Identifier, '('}",
            ),
        ];
        for (e, detail) in cases {
            assert_eq!(
                message(e),
                format!("Invalid expression: {e}\nError details:\n{detail}"),
                "{e}"
            );
        }
    }

    #[test]
    fn valid_expressions() {
        assert_eq!(parse("1abc").unwrap().names(), ["abc"]);
        assert_eq!(
            parse("has-role$").unwrap(),
            Expr::Call("has-role".into(), None)
        );
        assert_eq!(
            parse("has-role(a\\)b)").unwrap(),
            Expr::Call("has-role".into(), Some("a)b".into()))
        );
        assert_eq!(
            parse("has-role()").unwrap(),
            Expr::Call("has-role".into(), None)
        );
        assert_eq!(
            parse("has-role(admin) AND not is-member-of(g) or x")
                .unwrap()
                .names(),
            ["has-role", "is-member-of", "x"]
        );
        assert_eq!(
            parse("USER_ROLE_GRANTED(a b)").unwrap(),
            Expr::Call("USER_ROLE_GRANTED".into(), Some("a b".into()))
        );
    }
}
