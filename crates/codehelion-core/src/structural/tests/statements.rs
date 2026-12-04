//! What a statement is to Structural detection, end to end over built IR.

use super::*;
use crate::frontend::LiteralKind;

/// The kind a frontend would lex `text` as, enough for these fixtures.
fn kind_of(text: &str) -> TokenKind {
    if text.starts_with('"') {
        TokenKind::Literal(LiteralKind::String)
    } else if text.chars().all(|c| c.is_ascii_digit()) {
        TokenKind::Literal(LiteralKind::Integer)
    } else if matches!(text, "int" | "long" | "return") {
        TokenKind::Keyword
    } else if text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        TokenKind::Identifier
    } else {
        TokenKind::Punctuation
    }
}

/// Tokens laid out a fixed stride apart, as a lexer would hand them over.
struct Layout {
    tokens: Vec<Token>,
}

impl Layout {
    /// Append one token on `line`, returning its index.
    fn push(&mut self, text: &str, line: u32) -> usize {
        let index = self.tokens.len();
        let start_byte = index * 32;
        self.tokens.push(Token {
            kind: kind_of(text),
            text: text.into(),
            span: SourceSpan {
                start_byte,
                end_byte: start_byte + text.len(),
                start_line: line,
                start_column: 1,
            },
        });
        index
    }

    /// A childless node over tokens `start..end`.
    fn node(&self, shape: Shape, start: usize, end: usize, children: Vec<IrNode>) -> IrNode {
        IrNode {
            shape,
            name: None,
            token_start: start,
            token_end: end,
            range: ByteRange {
                start: self.tokens[start].span.start_byte,
                end: self.tokens[end - 1].span.end_byte,
            },
            children,
        }
    }
}

/// One C-shaped function: `signature { statements }`, each statement on its
/// own line and a direct child of the body block, as the C frontend emits it.
fn function_file(name: &str, signature: &[&str], statements: &[(Shape, &[&str])]) -> SyntaxIrFile {
    let mut layout = Layout { tokens: Vec::new() };
    for text in signature {
        layout.push(text, 1);
    }
    let block_start = layout.push("{", 1);
    let mut spans = Vec::new();
    let mut line = 1;
    for (shape, texts) in statements {
        line += 1;
        let start = layout.tokens.len();
        for text in *texts {
            layout.push(text, line);
        }
        spans.push((shape.clone(), start, layout.tokens.len()));
    }
    let block_end = layout.push("}", line + 1) + 1;
    let children = spans
        .into_iter()
        .map(|(shape, start, end)| layout.node(shape, start, end, Vec::new()))
        .collect();
    let block = layout.node(Shape::Block, block_start, block_end, children);
    let mut function = layout.node(Shape::Function, 0, block_end, vec![block]);
    function.name = Some(name.into());
    SyntaxIrFile {
        language: Language::C,
        frontend_version: "test",
        ir_schema_version: IR_SCHEMA_VERSION,
        tokens: layout.tokens,
        signatures: Vec::new(),
        roots: vec![function],
        diagnostics: Vec::new(),
        error_ranges: Vec::new(),
        depth_truncated: false,
        test_module: false,
    }
}

/// One statement of a fixture function.
const fn stmt(shape: Shape, texts: &'static [&'static str]) -> (Shape, &'static [&'static str]) {
    (shape, texts)
}

fn c_variant() -> BuildVariant {
    BuildVariant::structural(
        LanguageSelection {
            rust: false,
            c: true,
            cpp: false,
        },
        Language::C,
    )
}

fn analyze(files: &[SyntaxIrFile]) -> crate::structural::StructuralReport {
    crate::structural::analyze(
        files,
        &c_variant(),
        &StructuralConfig {
            min_clone_tokens: 1,
            ..StructuralConfig::default()
        },
    )
}

/// Every class the report states, across groups, carried-out pairs and runs.
fn reported_classes(report: &crate::structural::StructuralReport) -> Vec<CloneClass> {
    report
        .groups
        .groups
        .iter()
        .map(|group| group.clone_type)
        .chain(report.unrepresented.iter().map(|pair| pair.class))
        .chain(report.regions.iter().map(|region| region.clone_type))
        .collect()
}

const CALLS: [&[&str]; 6] = [
    &["open_log", "(", "path", ")", ";"],
    &["write_header", "(", "log", ",", "1", ")", ";"],
    &["flush", "(", "log", ")", ";"],
    &["write_body", "(", "log", ",", "rows", ")", ";"],
    &["flush", "(", "log", ")", ";"],
    &["close_log", "(", "log", ")", ";"],
];

/// A pasted sequence of call statements is a run of statements like any
/// other: the calls sit directly in the block, and a run of them repeats.
#[test]
fn six_shared_call_statements_are_a_structural_region() {
    let mut first = vec![stmt(Shape::VarDecl, &["int", "rows", "=", "count", ";"])];
    first.extend(CALLS.iter().map(|&call| stmt(Shape::Call, call)));
    let mut second: Vec<_> = CALLS.iter().map(|&call| stmt(Shape::Call, call)).collect();
    second.push(stmt(Shape::Return, &["return", "rows", ";"]));
    let files = vec![
        function_file("export_a", &["void", "export_a", "(", ")"], &first),
        function_file("export_b", &["int", "export_b", "(", ")"], &second),
    ];

    let report = analyze(&files);

    let shared = report.regions.iter().find(|region| {
        region.statements >= 6
            && region.occurrences.iter().any(|o| o.file == 0)
            && region.occurrences.iter().any(|o| o.file == 1)
    });
    assert!(
        shared.is_some(),
        "the six call statements must form a region; regions: {:?}",
        report.regions
    );
}

/// A Type-1 claim is that the copies differ in nothing but whitespace and
/// comments, so copies whose call arguments differ are at most Type-2.
#[test]
fn copies_differing_in_call_arguments_are_not_type1() {
    const FIRST: &[&str] = &[
        "record",
        "(",
        "y",
        ",",
        "z",
        ",",
        "100",
        ",",
        "\"first\"",
        ")",
        ";",
    ];
    const SECOND: &[&str] = &[
        "record",
        "(",
        "z",
        ",",
        "y",
        ",",
        "999",
        ",",
        "\"second\"",
        ")",
        ";",
    ];
    let body = |call: &'static [&'static str]| {
        vec![
            stmt(Shape::VarDecl, &["int", "a", "=", "1", ";"]),
            stmt(Shape::VarDecl, &["int", "b", "=", "2", ";"]),
            stmt(Shape::Assign, &["a", "=", "a", "+", "b", ";"]),
            stmt(Shape::Call, call),
            stmt(Shape::Return, &["return", "a", ";"]),
        ]
    };
    let files = vec![
        function_file("f", &["int", "f", "(", ")"], &body(FIRST)),
        function_file("f", &["int", "f", "(", ")"], &body(SECOND)),
    ];

    let report = analyze(&files);

    let classes = reported_classes(&report);
    assert!(!classes.is_empty(), "the copies must still be reported");
    assert!(
        !classes.contains(&CloneClass::Type1),
        "differing arguments are not a verbatim copy: {classes:?}"
    );
}

/// The statements are not the whole unit: copies whose bodies agree token for
/// token but whose signatures differ are a per-width family, not a verbatim
/// copy.
#[test]
fn copies_differing_only_in_their_signature_are_not_type1() {
    let body = vec![
        stmt(Shape::VarDecl, &["int", "y", "=", "x", "*", "2", ";"]),
        stmt(Shape::Assign, &["y", "=", "y", "+", "1", ";"]),
        stmt(Shape::Assign, &["y", "=", "y", "*", "y", ";"]),
        stmt(Shape::Assign, &["y", "=", "y", "-", "x", ";"]),
        stmt(Shape::Return, &["return", "y", ";"]),
    ];
    let files = vec![
        function_file(
            "scale_int",
            &["int", "scale_int", "(", "int", "x", ")"],
            &body,
        ),
        function_file(
            "scale_long",
            &["long", "scale_long", "(", "long", "x", ")"],
            &body,
        ),
    ];

    let report = analyze(&files);

    let unit_classes: Vec<CloneClass> = report
        .groups
        .groups
        .iter()
        .map(|group| group.clone_type)
        .chain(report.unrepresented.iter().map(|pair| pair.class))
        .collect();
    assert!(
        !unit_classes.is_empty(),
        "the two functions must still be related"
    );
    assert!(
        !unit_classes.contains(&CloneClass::Type1),
        "different signatures are not a verbatim copy: {unit_classes:?}"
    );
}
