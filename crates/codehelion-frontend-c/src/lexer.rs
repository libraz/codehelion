//! Error-tolerant lexer for the C language family.
//!
//! Whitespace and comments are dropped. Preprocessor directives are dropped
//! whole (through their `\` line continuations): Fast mode does not
//! preprocess, so both sides of an `#if` stay in the stream as ordinary
//! tokens while the directive lines themselves never pollute clone content.
//! Every other lexeme becomes a token carrying its preprocessor-normalized
//! text and a reporting-only source span. Malformed spans (unterminated strings,
//! characters and block comments) are recorded as diagnostics and lexing
//! resumes, so a single broken construct never discards the rest of the file.
//! Macros are not expanded: an invocation's name and delimiters are ordinary
//! tokens.
//!
//! The lexer is parameterized by a [`Dialect`], which supplies the keyword
//! set, the operator inventory and the dialect-only literal forms (raw
//! strings, digit separators), so the same machinery lexes both C and C++.

use codehelion_core::conditional::{ArmPath, ArmTracker, StaticCondition};
use codehelion_core::frontend::{
    Diagnostic, DiagnosticKind, LexemeInterner, LiteralKind, SourceSpan, Token, TokenKind,
};

use crate::dialect::Dialect;

/// Raw-string prefixes, longest first (C++ only; gated by the dialect).
const RAW_STRING_PREFIXES: &[&str] = &["u8R", "LR", "uR", "UR", "R"];

/// Encoding prefixes of ordinary string and character literals, longest first.
const TEXT_PREFIXES: &[&str] = &["u8", "L", "u", "U"];

/// C/C++ digraph spellings and their single-token meanings.
const DIGRAPHS: &[(&str, &str)] = &[
    ("%:%:", "##"),
    ("<:", "["),
    (":>", "]"),
    ("<%", "{"),
    ("%>", "}"),
    ("%:", "#"),
];

/// C/C++ trigraph spellings other than `??/`, which may form a line splice.
const TRIGRAPHS: &[(&str, &str)] = &[
    ("??=", "#"),
    ("??(", "["),
    ("??)", "]"),
    ("??<", "{"),
    ("??>", "}"),
    ("??!", "|"),
    ("??'", "^"),
    ("??-", "~"),
];

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[cfg(test)]
thread_local! {
    /// Lexer runs performed on the calling thread. Each test owns its thread,
    /// so this counts only the work that test asked for.
    static LEXES_RUN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Number of lexer runs performed on the calling thread so far.
#[cfg(test)]
fn lexes_run() -> usize {
    LEXES_RUN.with(std::cell::Cell::get)
}

struct Lexer<'d, 's> {
    dialect: &'d Dialect,
    source: &'s str,
    chars: Vec<char>,
    byte_at: Vec<usize>,
    i: usize,
    line: u32,
    column: u32,
    /// Whether a token has been emitted on the current line; a `#` may only
    /// start a preprocessor directive when nothing but whitespace and
    /// comments precede it on its line.
    line_has_token: bool,
    /// Per quote kind (`"`, `'`), the index up to which a directive literal
    /// has been shown to have no closing partner, so a later quote of that
    /// kind on the same logical line does not rescan to the line's end.
    unpartnered_until: [usize; 2],
    interner: LexemeInterner,
    tokens: Vec<Token>,
    diagnostics: Vec<Diagnostic>,
    conditional_directives: Vec<(usize, ConditionalDirective)>,
}

/// A position captured at the start of a token.
#[derive(Clone, Copy)]
struct Mark {
    index: usize,
    line: u32,
    column: u32,
}

impl<'d, 's> Lexer<'d, 's> {
    fn new(source: &'s str, dialect: &'d Dialect) -> Self {
        let chars: Vec<char> = source.chars().collect();
        let mut byte_at = Vec::with_capacity(chars.len() + 1);
        let mut byte = 0;
        for c in &chars {
            byte_at.push(byte);
            byte += c.len_utf8();
        }
        byte_at.push(source.len());
        Self {
            dialect,
            source,
            chars,
            byte_at,
            i: 0,
            line: 1,
            column: 1,
            line_has_token: false,
            unpartnered_until: [0; 2],
            interner: LexemeInterner::new(),
            tokens: Vec::new(),
            diagnostics: Vec::new(),
            conditional_directives: Vec::new(),
        }
    }

    /// The source text between a mark and the current position.
    fn text_from(&self, start: Mark) -> &'s str {
        &self.source[self.byte_at[start.index]..self.byte_at[self.i]]
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.i + ahead).copied()
    }

    const fn mark(&self) -> Mark {
        Mark {
            index: self.i,
            line: self.line,
            column: self.column,
        }
    }

    /// Consume the current character, tracking line and column.
    fn bump(&mut self) {
        if let Some(c) = self.chars.get(self.i) {
            if *c == '\n' {
                self.line += 1;
                self.column = 1;
            } else {
                self.column += 1;
            }
            self.i += 1;
        }
    }

    fn span_from(&self, start: Mark) -> SourceSpan {
        SourceSpan {
            start_byte: self.byte_at[start.index],
            end_byte: self.byte_at[self.i],
            start_line: start.line,
            start_column: start.column,
        }
    }

    fn push(&mut self, kind: TokenKind, start: Mark) {
        let text = self.interner.intern(self.text_from(start));
        self.tokens.push(Token {
            kind,
            text,
            span: self.span_from(start),
        });
    }

    /// Emit a token with preprocessor-normalized spelling but source span.
    fn push_normalized(&mut self, kind: TokenKind, start: Mark, text: &str) {
        let text = self.interner.intern(text);
        self.tokens.push(Token {
            kind,
            text,
            span: self.span_from(start),
        });
    }

    fn diagnose(&mut self, kind: DiagnosticKind, start: Mark) {
        let span = self.span_from(start);
        self.diagnostics.push(Diagnostic { kind, span });
    }

    /// Whether a `\` at the current position splices the line; if so consume
    /// it together with its line break.
    fn try_line_splice(&mut self) -> bool {
        let width = self.splice_width_at(0);
        if width == 0 {
            return false;
        }
        for _ in 0..width {
            self.bump();
        }
        true
    }

    /// Width, in characters, of the line continuations starting `ahead`
    /// characters past the current position; zero when there is none.
    ///
    /// Line splicing is translation phase 2 and tokenisation is phase 3, so a
    /// continuation is transparent *inside* a token. Every lookahead that
    /// decides a token's extent therefore measures across it rather than
    /// stopping at the backslash. Consecutive continuations count as one run.
    fn splice_width_at(&self, ahead: usize) -> usize {
        let mut width = 0;
        loop {
            let at = ahead + width;
            let marker = if self.peek(at) == Some('\\') {
                1
            } else if self.matches_ahead_at(at, "??/") {
                3
            } else {
                return width;
            };
            match (self.peek(at + marker), self.peek(at + marker + 1)) {
                (Some('\n'), _) => width += marker + 1,
                (Some('\r'), Some('\n')) => width += marker + 2,
                _ => return width,
            }
        }
    }

    /// The character `ahead` positions past the current one, seeing through a
    /// line continuation that precedes it.
    fn spliced_char_at(&self, ahead: usize) -> Option<char> {
        self.peek(ahead + self.splice_width_at(ahead))
    }

    /// Match `text` against the upcoming characters, seeing through line
    /// continuations, and return how many raw characters it spans.
    fn spliced_match(&self, text: &str) -> Option<usize> {
        let mut ahead = 0usize;
        for expected in text.chars() {
            ahead += self.splice_width_at(ahead);
            if self.peek(ahead) != Some(expected) {
                return None;
            }
            ahead += 1;
        }
        Some(ahead)
    }

    fn run(self) -> (Vec<Token>, Vec<Diagnostic>) {
        let (tokens, diagnostics, _) = self.run_with_directives();
        (tokens, diagnostics)
    }

    fn run_with_directives(
        mut self,
    ) -> (
        Vec<Token>,
        Vec<Diagnostic>,
        Vec<(usize, ConditionalDirective)>,
    ) {
        #[cfg(test)]
        LEXES_RUN.with(|count| count.set(count.get() + 1));
        while let Some(c) = self.peek(0) {
            // A UTF-8 BOM is an encoding marker, not source text. Consume it
            // only at byte zero. Keep its byte width in spans without letting
            // it shift the source column visible to users.
            if self.i == 0 && c == '\u{feff}' {
                self.i += 1;
                continue;
            }
            if c.is_whitespace() {
                if c == '\n' {
                    self.line_has_token = false;
                }
                self.bump();
                continue;
            }
            // The comment introducers are matched across line continuations:
            // `/\<newline>/` opens a line comment, exactly as it would after
            // the continuations were removed.
            if let Some(width) = self.spliced_match("//") {
                self.consume_line_comment(width);
                continue;
            }
            if let Some(width) = self.spliced_match("/*") {
                self.consume_block_comment(width);
                continue;
            }
            if self.is_directive_marker() && !self.line_has_token {
                self.consume_directive();
                continue;
            }
            if self.try_line_splice() {
                continue;
            }
            self.line_has_token = true;
            if self.try_prefixed_literal() {
                continue;
            }
            if c == '"' {
                let start = self.mark();
                self.consume_string_from(start);
                continue;
            }
            if c == '\'' {
                let start = self.mark();
                self.consume_char_from(start);
                continue;
            }
            if c.is_ascii_digit()
                || (c == '.' && self.spliced_char_at(1).is_some_and(|d| d.is_ascii_digit()))
            {
                self.consume_number();
                continue;
            }
            if is_ident_start(c) {
                self.consume_ident();
                continue;
            }
            self.consume_punct();
        }
        // Streams are long-lived (the whole scan holds every file's tokens),
        // so growth slack is returned to the allocator.
        self.tokens.shrink_to_fit();
        self.conditional_directives.shrink_to_fit();
        (self.tokens, self.diagnostics, self.conditional_directives)
    }

    /// Consume a `// ...` comment whose introducer spans `open_width`
    /// characters (more than two when a line continuation splits it).
    fn consume_line_comment(&mut self, open_width: usize) {
        for _ in 0..open_width {
            self.bump();
        }
        while let Some(c) = self.peek(0) {
            if self.try_line_splice() {
                // A spliced line continues the comment.
                continue;
            }
            if c == '\n' {
                break;
            }
            self.bump();
        }
    }

    /// Consume a `/* ... */` comment whose introducer spans `open_width`
    /// characters. C-family block comments do not nest.
    fn consume_block_comment(&mut self, open_width: usize) {
        let start = self.mark();
        for _ in 0..open_width {
            self.bump();
        }
        loop {
            if let Some(width) = self.spliced_match("*/") {
                for _ in 0..width {
                    self.bump();
                }
                break;
            }
            if self.peek(0).is_none() {
                self.diagnose(DiagnosticKind::UnterminatedBlockComment, start);
                break;
            }
            self.bump();
        }
        // A comment that crossed onto a new line leaves that line still
        // "empty": a `#` after it is that line's first token and may start a
        // directive.
        if self.line > start.line {
            self.line_has_token = false;
        }
    }

    /// Consume a preprocessor directive from its `#` through the end of the
    /// logical line, honouring `\` line continuations and embedded comments.
    fn consume_directive(&mut self) {
        let start = self.mark();
        while let Some(c) = self.peek(0) {
            if self.try_line_splice() {
                continue;
            }
            if c == '\\' {
                self.bump();
                continue;
            }
            if c == '\n' {
                // Leave the newline for the main loop, which resets the
                // line state.
                break;
            }
            if (c == '"' || c == '\'') && self.skip_directive_literal(c) {
                continue;
            }
            if let Some(width) = self.spliced_match("/*") {
                self.consume_block_comment(width);
                continue;
            }
            if let Some(width) = self.spliced_match("//") {
                self.consume_line_comment(width);
                break;
            }
            self.bump();
        }
        if let Some(directive) = directive(self.text_from(start)) {
            self.conditional_directives
                .push((self.byte_at[start.index], directive));
        }
    }

    /// Skip a quoted literal inside a directive so a comment opener within it
    /// is not read as a comment. A quote with no partner on its logical line
    /// (a digit separator, an apostrophe in prose) is left alone and `false`
    /// is returned with the position unchanged.
    fn skip_directive_literal(&mut self, quote: char) -> bool {
        let start = self.mark();
        // A failed scan starting at an earlier quote of this kind ran past this
        // one in the same state, so this one has no partner either.
        let kind = usize::from(quote == '\'');
        if start.index < self.unpartnered_until[kind] {
            return false;
        }
        self.bump();
        loop {
            if self.try_line_splice() {
                continue;
            }
            match self.peek(0) {
                None | Some('\n') => {
                    self.unpartnered_until[kind] = self.i;
                    self.i = start.index;
                    self.line = start.line;
                    self.column = start.column;
                    return false;
                }
                Some('\\') => {
                    self.bump();
                    while self.try_line_splice() {}
                    if !matches!(self.peek(0), None | Some('\n')) {
                        self.bump();
                    }
                }
                Some(c) => {
                    self.bump();
                    if c == quote {
                        return true;
                    }
                }
            }
        }
    }

    fn matches_ahead(&self, text: &str) -> bool {
        self.matches_ahead_at(0, text)
    }

    fn matches_ahead_at(&self, ahead: usize, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(k, ch)| self.peek(ahead + k) == Some(ch))
    }

    /// Handle encoding-prefixed and raw string/character literals (`L"..."`,
    /// `u8'...'`, `R"(...)"`, ...). Returns `true` if a token was produced.
    fn try_prefixed_literal(&mut self) -> bool {
        if self.dialect.raw_strings {
            for prefix in RAW_STRING_PREFIXES {
                if self.matches_ahead(prefix) && self.peek(prefix.len()) == Some('"') {
                    let start = self.mark();
                    for _ in 0..prefix.len() {
                        self.bump();
                    }
                    self.consume_raw_string_body(start);
                    return true;
                }
            }
        }
        for prefix in TEXT_PREFIXES {
            if !self.matches_ahead(prefix) {
                continue;
            }
            match self.peek(prefix.len()) {
                Some('"') => {
                    let start = self.mark();
                    for _ in 0..prefix.len() {
                        self.bump();
                    }
                    self.consume_string_from(start);
                    return true;
                }
                Some('\'') => {
                    let start = self.mark();
                    for _ in 0..prefix.len() {
                        self.bump();
                    }
                    self.consume_char_from(start);
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Consume a string literal; the current character is the opening `"` and
    /// `start` marks the beginning of the whole literal (including any
    /// encoding prefix). An unescaped line break ends the literal with a
    /// diagnostic, so a missing quote never swallows the rest of the file.
    fn consume_string_from(&mut self, start: Mark) {
        self.consume_quoted(
            start,
            '"',
            LiteralKind::String,
            DiagnosticKind::UnterminatedString,
        );
    }

    /// Consume a character literal (multi-character constants included); the
    /// current character is the opening `'`.
    fn consume_char_from(&mut self, start: Mark) {
        self.consume_quoted(
            start,
            '\'',
            LiteralKind::Char,
            DiagnosticKind::UnterminatedChar,
        );
    }

    /// Consume a quoted literal whose opening `quote` is the current
    /// character. Line continuations are transparent, so the token carries the
    /// spliced spelling, and an escape applies to the character that follows
    /// the continuations rather than to the backslash of one.
    fn consume_quoted(
        &mut self,
        start: Mark,
        quote: char,
        kind: LiteralKind,
        unterminated: DiagnosticKind,
    ) {
        let mut normalized = String::from(self.text_from(start));
        self.bump();
        normalized.push(quote);
        loop {
            if self.try_line_splice() {
                continue;
            }
            match self.peek(0) {
                None | Some('\n') => {
                    self.push_normalized(TokenKind::Literal(kind), start, &normalized);
                    self.diagnose(unterminated, start);
                    return;
                }
                Some('\\') => {
                    normalized.push('\\');
                    self.bump();
                    while self.try_line_splice() {}
                    match self.peek(0) {
                        None | Some('\n') => {}
                        Some(escaped) => {
                            normalized.push(escaped);
                            self.bump();
                        }
                    }
                }
                Some(c) if c == quote => {
                    normalized.push(c);
                    self.bump();
                    self.push_normalized(TokenKind::Literal(kind), start, &normalized);
                    return;
                }
                Some(c) => {
                    normalized.push(c);
                    self.bump();
                }
            }
        }
    }

    /// Consume a raw string body; the current character is the opening `"`
    /// and `start` marks the whole literal including its `R` prefix.
    fn consume_raw_string_body(&mut self, start: Mark) {
        // Opening `"`.
        self.bump();
        let mut delim: Vec<char> = Vec::new();
        loop {
            match self.peek(0) {
                Some('(') => {
                    self.bump();
                    break;
                }
                Some(c)
                    if c != '"'
                        && c != ')'
                        && c != '\\'
                        && !c.is_whitespace()
                        && delim.len() < 16 =>
                {
                    delim.push(c);
                    self.bump();
                }
                _ => {
                    // Malformed delimiter: emit what we have as a broken string.
                    self.push(TokenKind::Literal(LiteralKind::String), start);
                    self.diagnose(DiagnosticKind::UnterminatedString, start);
                    return;
                }
            }
        }
        loop {
            match self.peek(0) {
                None => {
                    self.push(TokenKind::Literal(LiteralKind::String), start);
                    self.diagnose(DiagnosticKind::UnterminatedString, start);
                    return;
                }
                Some(')') => {
                    let closes = delim
                        .iter()
                        .enumerate()
                        .all(|(k, &dc)| self.peek(1 + k) == Some(dc))
                        && self.peek(1 + delim.len()) == Some('"');
                    if closes {
                        for _ in 0..(delim.len() + 2) {
                            self.bump();
                        }
                        self.push(TokenKind::Literal(LiteralKind::String), start);
                        return;
                    }
                    self.bump();
                }
                Some(_) => self.bump(),
            }
        }
    }

    /// Consume a numeric literal. Like an identifier, a number is one token
    /// across line continuations, so the spelling it carries is the spliced
    /// one rather than the raw source slice.
    fn consume_number(&mut self) {
        let start = self.mark();
        let hex = self.spliced_match("0x").is_some() || self.spliced_match("0X").is_some();
        let mut is_float = false;
        // A user-defined suffix starts at `_` and is not numeric: an `e` or a
        // `.` in it says nothing about the value.
        let mut in_suffix = false;
        let mut normalized = String::new();
        loop {
            if self.try_line_splice() {
                continue;
            }
            let Some(ch) = self.peek(0) else {
                break;
            };
            if ch == '_' {
                in_suffix = true;
            }
            if in_suffix {
                if !is_ident_continue(ch) {
                    break;
                }
                normalized.push(ch);
                self.bump();
            } else if ch == '.' {
                // Do not swallow a `...` (GNU case ranges like `1 ... 5`).
                if self.spliced_char_at(1) == Some('.') {
                    break;
                }
                is_float = true;
                normalized.push(ch);
                self.bump();
            } else if (hex && matches!(ch, 'p' | 'P')) || (!hex && matches!(ch, 'e' | 'E')) {
                // Hexadecimal floats use a `p` exponent, decimal ones `e`.
                is_float = true;
                normalized.push(ch);
                self.bump();
                while self.try_line_splice() {}
                if let Some(sign @ ('+' | '-')) = self.peek(0) {
                    normalized.push(sign);
                    self.bump();
                }
            } else if ch == '\''
                && self.dialect.digit_separators
                && self
                    .spliced_char_at(1)
                    .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                // Digit separator, kept in the token text.
                normalized.push(ch);
                self.bump();
            } else if is_ident_continue(ch) {
                normalized.push(ch);
                self.bump();
            } else {
                break;
            }
        }
        let kind = if is_float {
            LiteralKind::Float
        } else {
            LiteralKind::Integer
        };
        self.push_normalized(TokenKind::Literal(kind), start, &normalized);
    }

    fn consume_ident(&mut self) {
        let start = self.mark();
        let mut normalized = String::new();
        loop {
            if self.try_line_splice() {
                continue;
            }
            let Some(ch) = self.peek(0) else {
                break;
            };
            if !is_ident_continue(ch) {
                break;
            }
            normalized.push(ch);
            self.bump();
        }
        let kind = if self.dialect.keywords.contains(&normalized.as_str()) {
            TokenKind::Keyword
        } else {
            TokenKind::Identifier
        };
        self.push_normalized(kind, start, &normalized);
    }

    /// Consume a punctuator. Multi-character operators, digraphs and trigraphs
    /// are matched across line continuations and carry their canonical
    /// spelling, so `+\<newline>=` is the one `+=` token it becomes in
    /// translation phase 2.
    fn consume_punct(&mut self) {
        let start = self.mark();
        for &(spelling, normalized) in DIGRAPHS.iter().chain(TRIGRAPHS) {
            // C++ gives `<::` a dedicated maximal-munch exception: unless the
            // fourth character is `:` or `>`, the `<` is its own token and
            // the following `::` is scope resolution, not the `<:` digraph
            // followed by `:`. The C dialect has no `::` operator and keeps
            // the ordinary digraph rule.
            if spelling == "<:"
                && self.dialect.multi_punct.contains(&"::")
                && let Some(width) = self.spliced_match("<::")
                && !matches!(self.spliced_char_at(width), Some(':' | '>'))
            {
                continue;
            }
            if let Some(width) = self.spliced_match(spelling) {
                for _ in 0..width {
                    self.bump();
                }
                self.push_normalized(TokenKind::Punctuation, start, normalized);
                return;
            }
        }
        for op in self.dialect.multi_punct {
            if let Some(width) = self.spliced_match(op) {
                for _ in 0..width {
                    self.bump();
                }
                self.push_normalized(TokenKind::Punctuation, start, op);
                return;
            }
        }
        // Single character. ASCII punctuation is punctuation; anything else
        // that reached here is not lexable.
        let c = self.peek(0).unwrap_or('\0');
        self.bump();
        if c.is_ascii() && !c.is_alphanumeric() {
            self.push(TokenKind::Punctuation, start);
        } else {
            self.push(TokenKind::Unknown, start);
            self.diagnose(DiagnosticKind::UnexpectedCharacter, start);
        }
    }

    fn is_directive_marker(&self) -> bool {
        self.peek(0) == Some('#') || self.matches_ahead("%:") || self.matches_ahead("??=")
    }
}

/// Lex `source` under `dialect` into tokens and diagnostics.
#[must_use]
pub fn lex(source: &str, dialect: &Dialect) -> (Vec<Token>, Vec<Diagnostic>) {
    Lexer::new(source, dialect).run()
}

/// Lex `source` under `dialect`, keeping the conditional directives it passed.
///
/// The directives are a by-product of the same scan that produces the tokens,
/// so a caller that needs both takes them from here rather than lexing the
/// text a second time.
#[must_use]
pub fn lex_with_directives(
    source: &str,
    dialect: &Dialect,
) -> (Vec<Token>, Vec<Diagnostic>, ConditionalDirectives) {
    let (tokens, diagnostics, directives) = Lexer::new(source, dialect).run_with_directives();
    (tokens, diagnostics, ConditionalDirectives(directives))
}

/// The conditional-compilation directives one lex passed, in source order.
///
/// Produced by [`lex_with_directives`] and consumed by [`conditional_paths`];
/// the arm paths of a file are derived from the lex that already ran, never
/// from a fresh one over the same text.
#[derive(Debug, Clone, Default)]
pub struct ConditionalDirectives(Vec<(usize, ConditionalDirective)>);

/// Record the preprocessor arm active at each token.
///
/// Directives never become clone content, but their nesting determines whether
/// two otherwise-equal C-family snippets can coexist in one build. This pass
/// intentionally recognises only literal `0` / `1` conditions; macro and
/// expression evaluation belongs to a compiler frontend, not Fast mode.
///
/// `tokens` and `directives` must come from the same lex, which is what makes
/// the byte offsets of the two comparable.
#[must_use]
pub fn conditional_paths(tokens: &[Token], directives: &ConditionalDirectives) -> Vec<ArmPath> {
    let directives = &directives.0;
    if !directives_are_balanced(directives) {
        return vec![ArmPath::default(); tokens.len()];
    }
    let mut next_directive = 0usize;
    let mut tracker = ArmTracker::default();
    let mut paths = Vec::with_capacity(tokens.len());
    for token in tokens {
        while directives
            .get(next_directive)
            .is_some_and(|(offset, _)| *offset < token.span.start_byte)
        {
            apply_directive(&mut tracker, directives[next_directive].1);
            next_directive += 1;
        }
        paths.push(tracker.current());
    }
    paths
}

/// Refuse to infer exclusions from an unterminated or otherwise unbalanced
/// directive sequence. Missing a suppression is safer than hiding a clone.
fn directives_are_balanced(directives: &[(usize, ConditionalDirective)]) -> bool {
    let mut depth = 0usize;
    for (_, directive) in directives {
        match directive {
            ConditionalDirective::Begin(_) => depth = depth.saturating_add(1),
            ConditionalDirective::Next(_) | ConditionalDirective::End if depth == 0 => {
                return false;
            }
            ConditionalDirective::Next(_) => {}
            ConditionalDirective::End => depth -= 1,
        }
    }
    depth == 0
}

/// One directive that changes the active conditional arm.
#[derive(Debug, Clone, Copy)]
enum ConditionalDirective {
    /// Enter an `#if`-style condition.
    Begin(StaticCondition),
    /// Enter an `#elif` or `#else` arm.
    Next(StaticCondition),
    /// Leave an `#endif`.
    End,
}

/// Classify one lexically recognised directive line.
fn directive(line: &str) -> Option<ConditionalDirective> {
    let line = line.trim_start_matches([' ', '\t', '\r']);
    let line = line
        .strip_prefix('#')
        .or_else(|| line.strip_prefix("%:"))
        .or_else(|| line.strip_prefix("??="))?
        .trim_start();
    let word_end = line
        .find(|ch: char| !ch.is_ascii_alphabetic())
        .unwrap_or(line.len());
    let (word, tail) = line.split_at(word_end);
    let condition = static_condition(tail);
    match word {
        "if" => Some(ConditionalDirective::Begin(condition)),
        "ifdef" | "ifndef" => Some(ConditionalDirective::Begin(StaticCondition::Unknown)),
        "elif" => Some(ConditionalDirective::Next(condition)),
        "elifdef" | "elifndef" | "else" => {
            Some(ConditionalDirective::Next(StaticCondition::Unknown))
        }
        "endif" => Some(ConditionalDirective::End),
        _ => None,
    }
}

/// Recognise only a whole literal condition; anything richer stays unknown.
///
/// A trailing comment is not part of the condition, in either spelling: `#if 0
/// // off` and `#if 0 /* off */` say the same thing and must classify the same
/// way.
fn static_condition(tail: &str) -> StaticCondition {
    let tail = tail.split_once("//").map_or(tail, |(before, _)| before);
    let mut condition = String::new();
    let mut rest = tail;
    while let Some((before, after)) = rest.split_once("/*") {
        condition.push_str(before);
        // The comment stood between two lexemes; keep them apart.
        condition.push(' ');
        let Some((_, remainder)) = after.split_once("*/") else {
            // An unterminated comment leaves nothing readable behind it.
            rest = "";
            break;
        };
        rest = remainder;
    }
    condition.push_str(rest);
    match condition.trim() {
        "0" => StaticCondition::False,
        "1" => StaticCondition::True,
        _ => StaticCondition::Unknown,
    }
}

/// Apply a recognised directive to the current lexical arm.
fn apply_directive(tracker: &mut ArmTracker, directive: ConditionalDirective) {
    match directive {
        ConditionalDirective::Begin(condition) => tracker.begin(condition),
        ConditionalDirective::Next(condition) => tracker.next_arm(condition),
        ConditionalDirective::End => tracker.end(),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::dialect;

    fn lex_c(source: &str) -> (Vec<Token>, Vec<Diagnostic>) {
        lex(source, &dialect::C)
    }

    fn texts(source: &str) -> Vec<String> {
        lex_c(source).0.iter().map(|t| t.text.to_string()).collect()
    }

    #[test]
    fn splits_keywords_identifiers_and_operators() {
        let (tokens, diags) = lex_c("static int add(int a, struct pair *p) { return a + p->x; }");
        assert!(diags.is_empty(), "diags: {diags:?}");
        let pairs: Vec<_> = tokens.iter().map(|t| (t.kind, t.text.as_str())).collect();
        assert_eq!(pairs[0], (TokenKind::Keyword, "static"));
        assert_eq!(pairs[1], (TokenKind::Keyword, "int"));
        assert_eq!(pairs[2], (TokenKind::Identifier, "add"));
        assert!(pairs.contains(&(TokenKind::Punctuation, "->")));
        assert!(pairs.contains(&(TokenKind::Keyword, "struct")));
    }

    #[test]
    fn drops_comments_and_whitespace() {
        let src = "int x; // trailing\n/* block\nspanning lines */ int y;";
        let texts = texts(src);
        assert!(!texts.iter().any(|t| t.contains("trailing")));
        assert!(!texts.iter().any(|t| t.contains("spanning")));
        assert!(texts.contains(&"x".to_string()));
        assert!(texts.contains(&"y".to_string()));
    }

    #[test]
    fn preprocessor_directives_are_dropped_whole() {
        let src = "#include <stdio.h>\n#define TWICE(x) \\\n    ((x) + (x))\nint y;\n";
        let (tokens, diags) = lex_c(src);
        assert!(diags.is_empty(), "diags: {diags:?}");
        let texts: Vec<_> = tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(texts, vec!["int", "y", ";"]);
    }

    #[test]
    fn a_comment_opener_inside_a_directive_literal_is_not_a_comment() {
        let src = "#define OPEN \"/*\"\n#define SLASHES '//'\n#define N 1'000 /* a\nb */\nint f;\n";
        let (tokens, diags) = lex_c(src);
        assert!(diags.is_empty(), "diags: {diags:?}");
        let texts: Vec<_> = tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(texts, vec!["int", "f", ";"]);
    }

    #[test]
    fn directive_after_a_multiline_comment_is_still_a_directive() {
        let src = "int x; /* comment\nspanning */ #define GONE 1\nint y;";
        let texts = texts(src);
        assert_eq!(texts, vec!["int", "x", ";", "int", "y", ";"]);
    }

    #[test]
    fn a_hash_after_code_on_the_same_line_is_ordinary_punctuation() {
        // Not a directive: `#` is not the first token of its line.
        let (tokens, _) = lex_c("int a; # 1\nint b;");
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Punctuation && t.text == "#")
        );
    }

    #[test]
    fn conditional_compilation_keeps_both_branches() {
        let src = "#if FLAG\nint a;\n#else\nint b;\n#endif\n";
        let texts = texts(src);
        assert_eq!(texts, vec!["int", "a", ";", "int", "b", ";"]);
    }

    #[test]
    fn conditional_paths_separate_alternative_arms_and_literal_dead_code() {
        let src = "#ifdef _WIN32\nint windows_value;\n#else\nint unix_value;\n#endif\n#if 0\nint dead_value;\n#else\nint live_value;\n#endif\n";
        let (tokens, diagnostics, directives) = lex_with_directives(src, &dialect::C);
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        let paths = conditional_paths(&tokens, &directives);
        let path_for = |name: &str| {
            let index = tokens
                .iter()
                .position(|token| token.text == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            &paths[index]
        };

        assert!(path_for("windows_value").excludes(path_for("unix_value")));
        assert!(path_for("dead_value").is_unreachable());
        assert!(!path_for("live_value").is_unreachable());
    }

    #[test]
    fn unclosed_conditionals_do_not_invent_an_exclusion() {
        let src = "#ifdef MAYBE\nint first_value;\n#else\nint second_value;\n";
        let (tokens, diagnostics, directives) = lex_with_directives(src, &dialect::C);
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        let paths = conditional_paths(&tokens, &directives);
        let path_for = |name: &str| {
            let index = tokens
                .iter()
                .position(|token| token.text == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            &paths[index]
        };

        assert!(
            !path_for("first_value").excludes(path_for("second_value")),
            "malformed directives must not hide a Fast finding"
        );
    }

    #[test]
    fn comment_pseudo_directives_do_not_make_code_unreachable() {
        let src = "// #if 0\nint still_live;\n// #endif\n";
        let (tokens, diagnostics, directives) = lex_with_directives(src, &dialect::C);
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        let paths = conditional_paths(&tokens, &directives);
        let index = tokens
            .iter()
            .position(|token| token.text == "still_live")
            .unwrap_or_else(|| panic!("missing still_live"));
        assert!(!paths[index].is_unreachable());
    }

    #[test]
    fn a_fast_pass_over_one_source_lexes_it_once() {
        let src = "#if 0\nint dead_value;\n#else\nint live_value;\n#endif\n";
        let before = lexes_run();
        let (tokens, diagnostics, directives) = lex_with_directives(src, &dialect::C);
        let paths = conditional_paths(&tokens, &directives);
        assert_eq!(
            lexes_run() - before,
            1,
            "arm paths come from the lex that already ran, not from a second one"
        );

        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        assert_eq!(paths.len(), tokens.len());
        let path_for = |name: &str| {
            let index = tokens
                .iter()
                .position(|token| token.text == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            &paths[index]
        };
        assert!(path_for("dead_value").is_unreachable());
        assert!(!path_for("live_value").is_unreachable());
    }

    #[test]
    fn strings_and_chars_lex_with_escapes_and_prefixes() {
        let (tokens, diags) = lex_c("char *s = \"a \\\"q\\\" b\"; char c = 'x'; int m = 'ab';");
        assert!(diags.is_empty(), "diags: {diags:?}");
        let strings: Vec<_> = tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Literal(LiteralKind::String))
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(strings, vec!["\"a \\\"q\\\" b\""]);
        let chars: Vec<_> = tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Literal(LiteralKind::Char))
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(chars, vec!["'x'", "'ab'"]);

        let (tokens, diags) = lex_c("const wchar_t *w = L\"wide\"; int u = u8\"n\"[0];");
        assert!(diags.is_empty(), "diags: {diags:?}");
        let strings: Vec<_> = tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Literal(LiteralKind::String))
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(strings, vec!["L\"wide\"", "u8\"n\""]);
    }

    #[test]
    fn unterminated_string_recovers_at_the_line_break() {
        let (tokens, diags) = lex_c("char *s = \"open;\nint next;");
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].kind, DiagnosticKind::UnterminatedString);
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Keyword && t.text == "int"),
            "lexing must continue on the next line"
        );
    }

    #[test]
    fn unterminated_char_and_block_comment_are_diagnosed() {
        let (_, diags) = lex_c("char c = 'x\nint y;");
        assert!(
            diags
                .iter()
                .any(|d| d.kind == DiagnosticKind::UnterminatedChar)
        );
        let (_, diags) = lex_c("int x; /* open");
        assert!(
            diags
                .iter()
                .any(|d| d.kind == DiagnosticKind::UnterminatedBlockComment)
        );
    }

    #[test]
    fn numbers_cover_hex_float_and_suffix_forms() {
        let (tokens, diags) = lex_c(
            "int a = 0xFF; double b = 1.5e3; double c = 0x1.8p3; long d = 100UL; float e = .5f; float f = 1.f;",
        );
        assert!(diags.is_empty(), "diags: {diags:?}");
        let by_text = |needle: &str| {
            tokens
                .iter()
                .find(|t| t.text == needle)
                .unwrap_or_else(|| panic!("token {needle} missing"))
                .kind
        };
        assert_eq!(by_text("0xFF"), TokenKind::Literal(LiteralKind::Integer));
        assert_eq!(by_text("1.5e3"), TokenKind::Literal(LiteralKind::Float));
        assert_eq!(by_text("0x1.8p3"), TokenKind::Literal(LiteralKind::Float));
        assert_eq!(by_text("100UL"), TokenKind::Literal(LiteralKind::Integer));
        assert_eq!(by_text(".5f"), TokenKind::Literal(LiteralKind::Float));
        assert_eq!(by_text("1.f"), TokenKind::Literal(LiteralKind::Float));
    }

    #[test]
    fn recovers_after_an_unexpected_character() {
        let (tokens, diags) = lex_c("int x = \u{20ac}; int next;");
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].kind, DiagnosticKind::UnexpectedCharacter);
        assert!(
            tokens
                .iter()
                .any(|t| t.kind == TokenKind::Identifier && t.text == "next")
        );
    }

    #[test]
    fn line_splices_join_code_lines() {
        // A backslash-newline inside ordinary code is consumed as whitespace.
        let texts = texts("int a \\\n= 1;");
        assert_eq!(texts, vec!["int", "a", "=", "1", ";"]);
    }

    #[test]
    fn line_splices_inside_identifiers_preserve_one_normalized_token() {
        let texts = texts("int spl\\\nit = 1; int mo??/\nre = split;");
        assert_eq!(
            texts,
            vec![
                "int", "split", "=", "1", ";", "int", "more", "=", "split", ";"
            ]
        );
    }

    #[test]
    fn a_line_splice_is_transparent_inside_every_kind_of_token() {
        // Line splicing is translation phase 2 and tokenisation is phase 3,
        // so a stream lexed with continuations in place must equal the one
        // lexed from the same text with them removed.
        for (spliced, joined) in [
            ("int a = 1; a +\\\n= 1;", "int a = 1; a += 1;"),
            ("int a = 12\\\n34;", "int a = 1234;"),
            ("double d = 1.5e\\\n3;", "double d = 1.5e3;"),
            ("double d = 0x1.8p\\\n3;", "double d = 0x1.8p3;"),
            ("int a = 0\\\nx1F;", "int a = 0x1F;"),
            (
                "int a = 1; /\\\n/ comment\nint b;",
                "int a = 1; // comment\nint b;",
            ),
            (
                "int a = 1; /\\\n* comment *\\\n/ int b;",
                "int a = 1; /* comment */ int b;",
            ),
            ("int a = 1 <\\\n< 2;", "int a = 1 << 2;"),
            ("int values ?\\\n?(2:> = 0;", "int values <:2:> = 0;"),
        ] {
            let observed: Vec<_> = lex_c(spliced)
                .0
                .iter()
                .map(|token| (token.kind, token.text.to_string()))
                .collect();
            let expected: Vec<_> = lex_c(joined)
                .0
                .iter()
                .map(|token| (token.kind, token.text.to_string()))
                .collect();
            assert_eq!(observed, expected, "{spliced:?}");
        }
    }

    #[test]
    fn a_line_continuation_inside_a_quoted_literal_is_transparent() {
        for (spliced, joined) in [
            ("char *s = \"abc\\\ndef\";", "char *s = \"abcdef\";"),
            ("char *s = \"abc\\\r\ndef\";", "char *s = \"abcdef\";"),
            ("char *s = \"abc??/\ndef\";", "char *s = \"abcdef\";"),
            ("char *s = \"abc\\\\\ndef\";", "char *s = \"abc\\def\";"),
            ("char *s = \"a\\\\\\\ndef\";", "char *s = \"a\\\\def\";"),
            ("char *s = \"a\\\n\\\nb\";", "char *s = \"ab\";"),
            ("char *s = \"a\\\\\\\"\";", "char *s = \"a\\\\\\\"\";"),
            ("int c = '\\\n\\n';", "int c = '\\n';"),
            ("char *s = L\"w\\\nx\";", "char *s = L\"wx\";"),
        ] {
            let (observed_tokens, observed_diags) = lex_c(spliced);
            let (expected_tokens, expected_diags) = lex_c(joined);
            let observed: Vec<_> = observed_tokens
                .iter()
                .map(|token| (token.kind, token.text.to_string()))
                .collect();
            let expected: Vec<_> = expected_tokens
                .iter()
                .map(|token| (token.kind, token.text.to_string()))
                .collect();
            assert_eq!(observed, expected, "{spliced:?}");
            assert_eq!(observed_diags.len(), expected_diags.len(), "{spliced:?}");
            assert!(observed_diags.is_empty(), "{spliced:?}");
        }
    }

    #[test]
    fn a_user_defined_suffix_does_not_decide_the_numeric_kind() {
        let kind_of = |source: &str| lex_c(source).0[0].kind;
        for source in ["5_sec", "7_min", "3_e", "0x1F_x", "10_f", "2_pm"] {
            assert_eq!(
                kind_of(source),
                TokenKind::Literal(LiteralKind::Integer),
                "{source}"
            );
        }
        for source in ["1.5_deg", "1e3_x", "2.5e-3_e", "0x1p3_x"] {
            assert_eq!(
                kind_of(source),
                TokenKind::Literal(LiteralKind::Float),
                "{source}"
            );
        }
    }

    #[test]
    fn a_condition_classifies_the_same_whichever_comment_syntax_trails_it() {
        for source in [
            "#if 0\nint dead_value;\n#endif\nint live_value;\n",
            "#if 0 // off\nint dead_value;\n#endif\nint live_value;\n",
            "#if 0 /* off */\nint dead_value;\n#endif\nint live_value;\n",
            "#if /* why */ 0\nint dead_value;\n#endif\nint live_value;\n",
        ] {
            let (tokens, _, directives) = lex_with_directives(source, &dialect::C);
            let paths = conditional_paths(&tokens, &directives);
            let path_for = |name: &str| {
                let index = tokens
                    .iter()
                    .position(|token| token.text == name)
                    .unwrap_or_else(|| panic!("missing {name} in {source:?}"));
                &paths[index]
            };
            assert!(path_for("dead_value").is_unreachable(), "{source:?}");
            assert!(!path_for("live_value").is_unreachable(), "{source:?}");
        }

        // A condition the pass cannot read stays unknown, comment or not.
        for source in [
            "#if FLAG\nint maybe_value;\n#endif\n",
            "#if FLAG /* x */\nint maybe_value;\n#endif\n",
        ] {
            let (tokens, _, directives) = lex_with_directives(source, &dialect::C);
            let paths = conditional_paths(&tokens, &directives);
            let index = tokens
                .iter()
                .position(|token| token.text == "maybe_value")
                .unwrap_or_else(|| panic!("missing maybe_value"));
            assert!(!paths[index].is_unreachable(), "{source:?}");
        }
    }

    #[test]
    fn digraphs_and_trigraphs_use_their_canonical_punctuation() {
        let texts = texts("%:define COUNT 2\nint values<:COUNT:> = <% 1, 2 %>; int flag ??= 1;");
        assert_eq!(
            texts,
            vec![
                "int", "values", "[", "COUNT", "]", "=", "{", "1", ",", "2", "}", ";", "int",
                "flag", "#", "1", ";"
            ]
        );
    }

    #[test]
    fn raw_strings_do_not_exist_in_c() {
        // `R"(x)"` in C is the identifier `R` followed by an ordinary string.
        let (tokens, diags) = lex_c("R\"(x)\"");
        assert!(diags.is_empty(), "diags: {diags:?}");
        assert_eq!(tokens[0].kind, TokenKind::Identifier);
        assert_eq!(tokens[0].text, "R");
        assert_eq!(tokens[1].kind, TokenKind::Literal(LiteralKind::String));
    }

    #[test]
    fn spans_are_byte_accurate() {
        let (tokens, _) = lex_c("int x;");
        let x = tokens.iter().find(|t| t.text == "x").expect("x token");
        assert_eq!(x.span.start_byte, 4);
        assert_eq!(x.span.end_byte, 5);
        assert_eq!(x.span.start_line, 1);
    }

    #[test]
    fn skips_a_leading_utf8_bom_without_shifting_source_columns() {
        let (tokens, diagnostics) = lex_c("\u{feff}int value;");
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");

        let keyword = &tokens[0];
        assert_eq!(keyword.kind, TokenKind::Keyword);
        assert_eq!(keyword.text, "int");
        assert_eq!(keyword.span.start_byte, 3);
        assert_eq!(keyword.span.start_line, 1);
        assert_eq!(keyword.span.start_column, 1);
    }

    /// What lexing a file of the untrusted size has to stay under. The bound
    /// separates a scan costing the file's length from one costing its square,
    /// not a quick machine from a loaded one.
    const LINEAR_LEX_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

    fn untrusted_file_bytes() -> usize {
        usize::try_from(codehelion_core::execution::Limits::untrusted().max_file_bytes)
            .expect("file limit fits in usize")
    }

    #[test]
    fn unpartnered_directive_quotes_lex_in_linear_time() {
        // Each escaped quote after an unpartnered one is itself a quote with no
        // partner; rescanning the rest of the logical line for every one is
        // quadratic.
        let groups = untrusted_file_bytes() / 2;
        let spliced = untrusted_file_bytes() / 4;
        for source in [
            format!("#define X \"{}\nint tail;\n", "\\\"".repeat(groups)),
            format!("#define X '{}\nint tail;\n", "\\'\\\n".repeat(spliced)),
        ] {
            let started = std::time::Instant::now();
            let (tokens, _) = lex_c(&source);
            let elapsed = started.elapsed();
            assert!(tokens.iter().any(|token| token.text == "tail"));
            assert!(elapsed < LINEAR_LEX_BOUND, "lexing took {elapsed:?}");
        }
    }

    #[test]
    fn a_directive_literal_still_hides_a_comment_opener_after_an_unpartnered_quote() {
        // The apostrophe has no partner; the string after it does.
        let (tokens, _) = lex_c("#define X it's \"/*\" y\nint tail;\n/* end */\nint last;\n");
        for name in ["tail", "last"] {
            assert!(tokens.iter().any(|token| token.text == name), "{name}");
        }
    }
}
