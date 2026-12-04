//! Coarse unit-boundary detection over a C-family token stream.
//!
//! Boundaries are the clone-report anchors: function definitions, methods
//! (functions inside a record body), record bodies (`struct`/`union`/`class`
//! and `enum` definitions) and, for C++, block-bodied lambdas. Detection is a delimiter-matching
//! heuristic over tokens, not a parse; in Fast mode no syntax tree is built
//! and the preprocessor never runs.
//!
//! A function definition is recognised from its body brace: walking backwards
//! over signature-trailer tokens (`const`, `noexcept`, `requires`, a trailing
//! return type, ...) must reach the parameter list's `)`, whose matching `(`
//! must be preceded by the function's name — directly, or through an explicit
//! template argument list. Constructor initialiser lists are walked through
//! entry by entry. The heuristic is deliberately conservative: constructs a
//! lexer cannot classify with confidence (K&R definitions, function-try-blocks,
//! functions returning function pointers) are left un-anchored rather than
//! risking spurious units.
//!
//! The walking itself — skipping a balanced group, the trailer vocabulary, the
//! record-versus-declarator decision — lives in the crate's private
//! `declarator` module, so C and C++ and every rule below share one
//! implementation of it.

use std::collections::HashMap;

use codehelion_core::frontend::{
    Diagnostic, DiagnosticKind, SourceSpan, Token, TokenKind, Unit, UnitKind,
};

use codehelion_core::ir::Shape;

use crate::declarator::{self, DelimPairs, delim_pairs, group_close, group_open};
use crate::dialect::Dialect;

/// Tokens that may immediately precede a lambda's `[` (expression position).
const LAMBDA_PRECEDER_PUNCT: &[&str] = &[
    "=", "(", ",", "{", ";", ":", "?", "&&", "||", "!", "<", ">", "<<", ">>", "+", "-", "*", "/",
    "%",
];

/// Keywords that may immediately precede a lambda's `[`.
const LAMBDA_PRECEDER_KEYWORDS: &[&str] = &[
    "return",
    "co_return",
    "co_yield",
    "co_await",
    "case",
    "else",
    "do",
];

/// Detect unit boundaries and recoverable boundary errors under `dialect`.
#[must_use]
pub fn detect(tokens: &[Token], dialect: &Dialect) -> (Vec<Unit>, Vec<Diagnostic>) {
    let pairs = delim_pairs(tokens);
    let records = record_units(tokens, &pairs, dialect);
    let scopes = Scopes::new(tokens, &pairs, &records);

    let mut units = records;
    let mut diagnostics = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        if token.kind == TokenKind::Punctuation
            && token.text == "{"
            && let Some(result) = function_unit(tokens, &pairs, &scopes, dialect, i)
        {
            match result {
                Ok(unit) => units.push(unit),
                Err(span) => diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::UnmatchedDelimiter,
                    span,
                }),
            }
        }
        if dialect.lambdas
            && token.kind == TokenKind::Punctuation
            && token.text == "["
            && let Some(unit) = lambda_unit(tokens, &pairs, i)
        {
            units.push(unit);
        }
    }

    units.sort_by_key(|u| (u.token_start, u.token_end));
    (units, diagnostics)
}

/// Record bodies: `struct`/`union` (and for C++ `class`) definitions, and
/// `enum` definitions, which Structural mode also emits as record nodes.
fn record_units(tokens: &[Token], pairs: &DelimPairs, dialect: &Dialect) -> Vec<Unit> {
    let mut out = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let is_enum = token.kind == TokenKind::Keyword && token.text == "enum";
        if !is_enum && !declarator::is_record_keyword(token, dialect) {
            continue;
        }
        // A record keyword inside a `template <...>` list introduces a type
        // parameter, at any nesting depth; `enum class` names an enumeration.
        if declarator::is_template_parameter_position(tokens, i) {
            continue;
        }
        if i.checked_sub(1)
            .map(|p| &tokens[p])
            .is_some_and(|prev| prev.kind == TokenKind::Keyword && prev.text == "enum")
        {
            continue;
        }
        // `enum class E` / `enum struct E` carry the scoped-enum keyword
        // before the tag; the header starts after it.
        let scoped = is_enum
            && tokens.get(i + 1).is_some_and(|next| {
                next.kind == TokenKind::Keyword && matches!(next.text.as_str(), "class" | "struct")
            });
        let header_start = i + 1 + usize::from(scoped);
        let Some(header) = declarator::record_header(tokens, pairs, header_start) else {
            continue;
        };
        let Some(close) = group_close(pairs, header.body_open) else {
            continue;
        };
        out.push(Unit {
            kind: UnitKind::Record,
            name: header.name.map(|name| tokens[name].text.to_string()),
            token_start: i,
            token_end: close + 1,
            span: span_of(tokens, i, close),
        });
    }
    out
}

/// Brace and record context of every token, computed once per file so that
/// classifying each function candidate costs a lookup instead of a walk back
/// over everything before it.
struct Scopes {
    /// The innermost `{` still open at each token.
    enclosing_brace: Vec<Option<usize>>,
    /// Smallest start of a record whose token range ends at a given exclusive
    /// end.
    record_start_by_end: HashMap<usize, usize>,
    /// Whether each token lies strictly inside some record's range.
    inside_record: Vec<bool>,
}

impl Scopes {
    fn new(tokens: &[Token], pairs: &DelimPairs, records: &[Unit]) -> Self {
        let mut enclosing_brace = Vec::with_capacity(tokens.len());
        let mut braces: Vec<usize> = Vec::new();
        // Brace depth at each open `(` or `[`, so that a group closing over an
        // unclosed `{` gives it back, as a walk stepping over the whole group
        // would.
        let mut depth_at_open = vec![0usize; tokens.len()];
        for (i, token) in tokens.iter().enumerate() {
            enclosing_brace.push(braces.last().copied());
            if token.kind != TokenKind::Punctuation {
                continue;
            }
            match token.text.as_str() {
                "{" => braces.push(i),
                "(" | "[" => depth_at_open[i] = braces.len(),
                "}" => {
                    if let Some(open) = group_open(tokens, pairs, i) {
                        while braces.last().is_some_and(|&top| top > open) {
                            braces.pop();
                        }
                        if braces.last() == Some(&open) {
                            braces.pop();
                        }
                    }
                }
                ")" | "]" => {
                    if let Some(open) = group_open(tokens, pairs, i) {
                        braces.truncate(depth_at_open[open]);
                    }
                }
                _ => {}
            }
        }

        let mut record_start_by_end: HashMap<usize, usize> = HashMap::new();
        let mut opened = vec![0i32; tokens.len() + 1];
        for record in records {
            record_start_by_end
                .entry(record.token_end)
                .and_modify(|start| *start = (*start).min(record.token_start))
                .or_insert(record.token_start);
            // Strictly inside: after the record's first token, before its end.
            if record.token_start + 1 < record.token_end {
                opened[record.token_start + 1] += 1;
                opened[record.token_end] -= 1;
            }
        }
        let mut open_records = 0i32;
        let inside_record: Vec<bool> = opened[..tokens.len()]
            .iter()
            .map(|change| {
                open_records += change;
                open_records > 0
            })
            .collect();

        Self {
            enclosing_brace,
            record_start_by_end,
            inside_record,
        }
    }

    /// Whether the token at `at` sits directly in the member scope of a record,
    /// as opposed to inside a member function's body within it.
    fn in_member_scope(&self, pairs: &DelimPairs, at: usize) -> bool {
        let Some(open) = self.enclosing_brace.get(at).copied().flatten() else {
            return false;
        };
        group_close(pairs, open).is_some_and(|close| {
            self.record_start_by_end
                .get(&(close + 1))
                .is_some_and(|&start| start < open)
        })
    }
}

/// Try to recognise the `{` at `body_open` as a function body.
fn function_unit(
    tokens: &[Token],
    pairs: &DelimPairs,
    scopes: &Scopes,
    dialect: &Dialect,
    body_open: usize,
) -> Option<Result<Unit, SourceSpan>> {
    // Walk backwards over the signature trailer to the parameter list.
    let mut j = body_open.checked_sub(1)?;
    for _ in 0..64 {
        let token = &tokens[j];
        match token.kind {
            TokenKind::Identifier => j = j.checked_sub(1)?,
            TokenKind::Keyword if declarator::is_trailer_keyword(&token.text) => {
                j = j.checked_sub(1)?;
            }
            // A template argument list in a trailing return type is stepped
            // over whole: a comma inside it is not trailer punctuation.
            TokenKind::Punctuation if matches!(token.text.as_str(), ">" | ">>") => {
                j = match group_open(tokens, pairs, j) {
                    Some(open) => open.checked_sub(1)?,
                    None => j.checked_sub(1)?,
                };
            }
            TokenKind::Punctuation if declarator::is_trailer_punct(&token.text) => {
                j = j.checked_sub(1)?;
            }
            TokenKind::Punctuation if token.text == ")" => {
                let open = group_open(tokens, pairs, j)?;
                // `noexcept(...)` / `throw()` / `decltype(...)` / `requires
                // (...)` groups belong to the trailer, and so does an
                // attribute specifier's group; skip them whole.
                if let Some(before) = open.checked_sub(1) {
                    let b = &tokens[before];
                    if (b.kind == TokenKind::Keyword
                        && declarator::is_trailer_group_keyword(&b.text))
                        || declarator::is_attribute_specifier(b)
                    {
                        j = before.checked_sub(1)?;
                        continue;
                    }
                }
                return resolve_signature(tokens, pairs, scopes, dialect, j, body_open);
            }
            // A `}` here can only be the last constructor-initialiser entry
            // (`: a(x), b{y} {`); the resolver walks the entries.
            TokenKind::Punctuation if token.text == "}" => {
                return resolve_signature(tokens, pairs, scopes, dialect, j, body_open);
            }
            _ => return None,
        }
    }
    None
}

/// Resolve the group closing at `close` back to the parameter list and the
/// function name, walking constructor-initialiser entries in between.
///
/// The name may be spelled with an explicit template argument list, both in an
/// initialiser entry (`: Base<int>(x)`) and on the declarator itself (an
/// explicit function-template specialisation); the shared declarator walk
/// steps over that group, so the two spellings resolve alike.
fn resolve_signature(
    tokens: &[Token],
    pairs: &DelimPairs,
    scopes: &Scopes,
    dialect: &Dialect,
    close: usize,
    body_open: usize,
) -> Option<Result<Unit, SourceSpan>> {
    let mut close = close;
    for _ in 0..32 {
        let open = group_open(tokens, pairs, close)?;

        // An operator function is named by its whole symbol, which no
        // identifier walk can read; it must be recognised before one runs.
        if tokens[close].text == ")"
            && let Some(keyword) = declarator::operator_keyword_before(tokens, open)
        {
            return Some(make_function(
                tokens,
                pairs,
                scopes,
                keyword,
                keyword,
                declarator::operator_name(tokens, keyword, open),
                body_open,
            ));
        }

        let name_i = declarator::declarator_name(tokens, open)?;
        let name_token = &tokens[name_i];

        if name_token.kind == TokenKind::Identifier {
            // An attribute specifier decorates a declaration without naming
            // one, and a record keyword directly before the candidate means
            // the group belongs to that record's header, not to a declarator.
            if declarator::is_attribute_specifier(name_token)
                || name_i
                    .checked_sub(1)
                    .is_some_and(|p| declarator::is_record_keyword(&tokens[p], dialect))
            {
                return None;
            }
            if let Some(sep_i) = name_i.checked_sub(1) {
                let sep = &tokens[sep_i];
                if sep.kind == TokenKind::Punctuation && matches!(sep.text.as_str(), ":" | ",") {
                    // A constructor-initialiser entry (`name(...)` or
                    // `name{...}`); the group before the separator is the
                    // previous entry or the parameter list itself.
                    let prev_i = sep_i.checked_sub(1)?;
                    let prev = &tokens[prev_i];
                    if prev.kind == TokenKind::Punctuation
                        && matches!(prev.text.as_str(), ")" | "}")
                    {
                        close = prev_i;
                        continue;
                    }
                    // `Ctor() noexcept : member(x)`: qualifiers sit between
                    // the parameter list and the entries.
                    if prev.kind == TokenKind::Keyword && declarator::is_trailer_keyword(&prev.text)
                    {
                        let list_end = (0..=prev_i).rev().find(|&k| {
                            !(tokens[k].kind == TokenKind::Keyword
                                && declarator::is_trailer_keyword(&tokens[k].text))
                        })?;
                        if tokens[list_end].text != ")" {
                            return None;
                        }
                        close = list_end;
                        continue;
                    }
                    // An access label (`public:`, `signals:`) ends before the
                    // declaration it precedes, so the name is not an entry.
                    if sep.text != ":"
                        || !matches!(prev.kind, TokenKind::Keyword | TokenKind::Identifier)
                    {
                        return None;
                    }
                }
            }
            // The parameter list itself must be parenthesised.
            if tokens[close].text != ")" {
                return None;
            }
            // A bare `MACRO(args) { ... }` is a block-bodied macro
            // invocation, not a C/C++ function definition. Apply this only
            // after walking constructor-initialiser entries back to the
            // actual parameter list.
            // No declaration follows a statement keyword, in a record's
            // method body as much as outside one.
            if name_i
                .checked_sub(1)
                .is_some_and(|p| is_statement_keyword(&tokens[p]))
            {
                return None;
            }
            if !has_declaration_prefix(tokens, name_i) && !scopes.in_member_scope(pairs, name_i) {
                return None;
            }
            let tilde = name_i
                .checked_sub(1)
                .is_some_and(|p| tokens[p].kind == TokenKind::Punctuation && tokens[p].text == "~");
            let unit_start = if tilde { name_i - 1 } else { name_i };
            return Some(make_function(
                tokens,
                pairs,
                scopes,
                unit_start,
                name_i,
                if tilde {
                    format!("~{}", name_token.text)
                } else {
                    name_token.text.to_string()
                },
                body_open,
            ));
        }

        return None;
    }
    None
}

/// Whether `token` is a keyword that starts or continues a statement, so that
/// `NAME(args) {` after it is a macro or call, never a declarator.
fn is_statement_keyword(token: &Token) -> bool {
    token.kind == TokenKind::Keyword
        && matches!(
            token.text.as_str(),
            "else" | "do" | "return" | "case" | "goto" | "throw" | "co_return" | "co_yield"
        )
}

/// Whether tokens before a candidate name can introduce a function declarator.
///
/// This deliberately only rejects the unqualified, bare identifier form. It
/// keeps user-defined return types, pointer/reference declarators, qualified
/// C++ names and destructors available to the conservative boundary finder.
fn has_declaration_prefix(tokens: &[Token], name_i: usize) -> bool {
    name_i.checked_sub(1).is_some_and(|previous| {
        let token = &tokens[previous];
        matches!(token.kind, TokenKind::Identifier | TokenKind::Keyword)
            || (token.kind == TokenKind::Punctuation
                && matches!(token.text.as_str(), "*" | "&" | "&&" | "::" | "~"))
    })
}

fn make_function(
    tokens: &[Token],
    pairs: &DelimPairs,
    scopes: &Scopes,
    unit_start: usize,
    name_i: usize,
    name: String,
    body_open: usize,
) -> Result<Unit, SourceSpan> {
    let end = group_close(pairs, body_open).ok_or_else(|| {
        // Do not turn a malformed body into a function that extends to EOF.
        // The caller records this at the Fast frontend's ordinary diagnostic
        // boundary, where scan summaries already count recovery events.
        span_of(tokens, body_open, body_open)
    })?;
    let kind = if scopes.inside_record[name_i] {
        UnitKind::Method
    } else {
        UnitKind::Function
    };
    Ok(Unit {
        kind,
        name: Some(name),
        token_start: unit_start,
        token_end: end + 1,
        span: span_of(tokens, unit_start, end),
    })
}

/// Try to recognise the `[` at `i` as the start of a block-bodied lambda.
///
/// Two shapes look like a capture list without being one. An attribute
/// specifier opens with a second `[`, which a capture list never does, and is
/// followed by whatever it decorates — left alone, `[[nodiscard]] int f() {}`
/// reads as a lambda whose body is the function's. The other is a declarator
/// that follows the capture list: a name and its parameter list are not
/// trailer material, so the search for the body brace stops there rather than
/// swallowing the declaration behind the brackets.
fn lambda_unit(tokens: &[Token], pairs: &DelimPairs, i: usize) -> Option<Unit> {
    if tokens
        .get(i + 1)
        .is_some_and(|next| next.kind == TokenKind::Punctuation && next.text == "[")
    {
        return None;
    }
    if let Some(prev) = i.checked_sub(1).map(|p| &tokens[p]) {
        let allowed = match prev.kind {
            TokenKind::Punctuation => LAMBDA_PRECEDER_PUNCT.contains(&prev.text.as_str()),
            TokenKind::Keyword => LAMBDA_PRECEDER_KEYWORDS.contains(&prev.text.as_str()),
            _ => false,
        };
        if !allowed {
            return None;
        }
    }
    let capture_close = group_close(pairs, i)?;

    // Optional parameter list.
    let mut k = capture_close + 1;
    if tokens.get(k).is_some_and(|t| t.text == "(") {
        k = group_close(pairs, k)? + 1;
    }

    // Forward trailer: specifiers and a trailing return type, then the body.
    for _ in 0..32 {
        let token = tokens.get(k)?;
        match token.kind {
            TokenKind::Punctuation if token.text == "{" => {
                let close = group_close(pairs, k)?;
                return Some(Unit {
                    kind: Shape::Closure.unit_kind()?,
                    name: None,
                    token_start: i,
                    token_end: close + 1,
                    span: span_of(tokens, i, close),
                });
            }
            TokenKind::Punctuation if token.text == "<" => {
                k = declarator::angle_group_close(tokens, k).map_or(k + 1, |close| close + 1);
            }
            TokenKind::Punctuation if declarator::is_trailer_punct(&token.text) => k += 1,
            TokenKind::Punctuation if token.text == "(" => {
                // `noexcept(...)` or a parenthesised return-type part.
                k = group_close(pairs, k)? + 1;
            }
            // A name followed by a parameter list is a function declarator,
            // not trailer material: the brackets before it decorate a
            // declaration and open no lambda.
            TokenKind::Identifier => {
                if tokens
                    .get(k + 1)
                    .is_some_and(|next| next.kind == TokenKind::Punctuation && next.text == "(")
                {
                    return None;
                }
                k += 1;
            }
            TokenKind::Keyword if declarator::is_lambda_trailer_keyword(&token.text) => k += 1,
            _ => return None,
        }
    }
    None
}

/// Build a reporting span covering the inclusive token range `[start, end]`.
const fn span_of(tokens: &[Token], start: usize, end: usize) -> SourceSpan {
    let first = tokens[start].span;
    let last = tokens[end].span;
    SourceSpan {
        start_byte: first.start_byte,
        end_byte: last.end_byte,
        start_line: first.start_line,
        start_column: first.start_column,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::declarator::MAX_DECLARATION_LOOKAHEAD;
    use crate::dialect;
    use crate::lexer::lex;

    fn units_of(source: &str) -> Vec<Unit> {
        detect(&lex(source, &dialect::C).0, &dialect::C).0
    }

    #[test]
    fn detects_a_free_function() {
        let units = units_of("int add(int a, int b) { return a + b; }");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].kind, UnitKind::Function);
        assert_eq!(units[0].name.as_deref(), Some("add"));
    }

    #[test]
    fn prototypes_are_not_units() {
        assert!(
            units_of("int add(int a, int b);").is_empty(),
            "{:?}",
            units_of("int add(int a, int b);")
        );
        assert!(
            units_of("extern void log_msg(const char *fmt, ...);").is_empty(),
            "{:?}",
            units_of("extern void log_msg(const char *fmt, ...);")
        );
    }

    #[test]
    fn control_flow_braces_are_not_functions() {
        let src = "void f(int n) { if (n) { g(); } while (n--) { h(); } \
                   for (;;) { break; } switch (n) { default: break; } do { i(); } while (0); }";
        let units = units_of(src);
        assert_eq!(units.len(), 1, "only `f` itself: {units:#?}");
        assert_eq!(units[0].name.as_deref(), Some("f"));
    }

    #[test]
    fn pointer_returning_and_static_functions_are_detected() {
        let units = units_of("static const char *dup(const char *s) { return s; }");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].kind, UnitKind::Function);
        assert_eq!(units[0].name.as_deref(), Some("dup"));
    }

    #[test]
    fn struct_definitions_are_records_but_declarators_are_not() {
        let units = units_of("struct point { int x; int y; };");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].kind, UnitKind::Record);
        assert_eq!(units[0].name.as_deref(), Some("point"));

        // `struct` in a return type must not produce a record unit.
        let units = units_of("struct point *make(void) { return 0; }");
        assert_eq!(units.len(), 1, "{units:#?}");
        assert_eq!(units[0].kind, UnitKind::Function);
        assert_eq!(units[0].name.as_deref(), Some("make"));
    }

    #[test]
    fn enum_definitions_are_records_but_uses_are_not() {
        let units = units_of("enum color { RED, GREEN };");
        assert_eq!(units.len(), 1, "{units:#?}");
        assert_eq!(units[0].kind, UnitKind::Record);
        assert_eq!(units[0].name.as_deref(), Some("color"));

        let units = units_of("typedef enum { A, B } letters;");
        assert_eq!(units.len(), 1, "{units:#?}");
        assert_eq!(units[0].kind, UnitKind::Record);
        assert_eq!(units[0].name, None);

        // A declaration or a return type names the enumeration, defining nothing.
        for source in [
            "enum color paint;",
            "enum color paint = RED;",
            "enum color pick(void);",
        ] {
            assert!(units_of(source).is_empty(), "{source}");
        }
        let units = units_of("enum color pick(void) { return RED; }");
        assert_eq!(units.len(), 1, "{units:#?}");
        assert_eq!(units[0].kind, UnitKind::Function);
    }

    #[test]
    fn an_attribute_specifier_between_the_keyword_and_the_body_keeps_the_record() {
        for source in [
            "struct __attribute__((packed)) S { int a; int b; };",
            "struct __declspec(align(8)) S { int a; int b; };",
            "struct S __attribute__((packed)) { int a; int b; };",
        ] {
            let units = units_of(source);
            assert_eq!(units.len(), 1, "{source}: {units:#?}");
            assert_eq!(units[0].kind, UnitKind::Record, "{source}");
            assert_eq!(units[0].name.as_deref(), Some("S"), "{source}");
        }
    }

    #[test]
    fn anonymous_typedef_struct_is_a_record_without_a_name() {
        let units = units_of("typedef struct { int a; } pair;");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].kind, UnitKind::Record);
        // The first identifier before the brace names the record; an
        // anonymous struct has none.
        assert_eq!(units[0].name, None);
    }

    #[test]
    fn function_like_macro_bodies_do_not_produce_units() {
        // The whole definition is a directive, dropped before unit detection.
        let units = units_of("#define ADD(a, b) ((a) + (b))\n");
        assert!(units.is_empty(), "units: {units:?}");
    }

    #[test]
    fn block_bodied_macro_invocations_are_not_function_units() {
        for invocation in [
            "TEST_F(QueueTest, Pushes) { ASSERT_TRUE(1); }",
            "list_for_each(node, head) { visit(node); }",
            "TAILQ_FOREACH(entry, queue, links) { consume(entry); }",
        ] {
            assert!(units_of(invocation).is_empty(), "{invocation}");
        }
    }

    #[test]
    fn initializer_braces_are_not_functions() {
        assert!(
            units_of("int a[] = {1, 2, 3};").is_empty(),
            "{:?}",
            units_of("int a[] = {1, 2, 3};")
        );
        assert!(
            units_of("struct p q = {1, 2};")
                .iter()
                .all(|u| u.kind != UnitKind::Function)
        );
    }

    #[test]
    fn a_units_token_range_covers_its_body() {
        let src = "int f(void) { return 1; }";
        let tokens = lex(src, &dialect::C).0;
        let (units, diagnostics) = detect(&tokens, &dialect::C);
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        let f = &units[0];
        assert_eq!(tokens[f.token_end - 1].text, "}");
        assert_eq!(tokens[f.token_start].text, "f");
    }

    #[test]
    fn record_declaration_lookahead_is_bounded() {
        let source = format!(
            "struct {} {{ int value; }};",
            "field ".repeat(MAX_DECLARATION_LOOKAHEAD)
        );
        let tokens = lex(&source, &dialect::C).0;
        let pairs = delim_pairs(&tokens);
        assert!(declarator::record_header(&tokens, &pairs, 1).is_none());
    }

    #[test]
    fn an_unclosed_function_body_is_not_stretched_to_end_of_file() {
        let tokens = lex("int tail(void) { int value = 1;", &dialect::C).0;
        let (units, diagnostics) = detect(&tokens, &dialect::C);

        assert!(units.is_empty(), "units: {units:?}");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].kind, DiagnosticKind::UnmatchedDelimiter);
    }

    /// The bound separates a detection costing the file's length from one
    /// costing its square, not a quick machine from a loaded one.
    const LINEAR_DETECT_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

    fn untrusted_file_bytes() -> usize {
        usize::try_from(codehelion_core::execution::Limits::untrusted().max_file_bytes)
            .expect("file limit fits in usize")
    }

    #[test]
    fn many_top_level_functions_are_detected_in_linear_time() {
        let source = "int f(){}\n".repeat(untrusted_file_bytes() / 10);
        let tokens = lex(&source, &dialect::C).0;

        let started = std::time::Instant::now();
        let (units, diagnostics) = detect(&tokens, &dialect::C);
        let elapsed = started.elapsed();

        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");
        assert_eq!(units.len(), untrusted_file_bytes() / 10);
        assert!(units.iter().all(|unit| unit.kind == UnitKind::Function));
        assert!(elapsed < LINEAR_DETECT_BOUND, "detection took {elapsed:?}");
    }

    #[test]
    fn many_records_with_methods_are_detected_in_linear_time() {
        let count = untrusted_file_bytes() / 40;
        let source = "struct S { void m() { if (1) { g(); } } };\n".repeat(count);
        let tokens = lex(&source, &dialect::C).0;

        let started = std::time::Instant::now();
        let (units, _) = detect(&tokens, &dialect::C);
        let elapsed = started.elapsed();

        let kind_count = |kind| units.iter().filter(|unit| unit.kind == kind).count();
        assert_eq!(kind_count(UnitKind::Record), count);
        assert_eq!(kind_count(UnitKind::Method), count);
        assert_eq!(kind_count(UnitKind::Function), 0);
        assert!(elapsed < LINEAR_DETECT_BOUND, "detection took {elapsed:?}");
    }
}
