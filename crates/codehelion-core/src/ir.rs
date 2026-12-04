//! The Syntax IR: a language-neutral structural view of one source file.
//!
//! Structural mode compares code by shape, not just by token content. Each
//! frontend parses a file with its real parser and maps the resulting tree
//! onto this IR: a token stream (the same [`Token`] representation Fast mode
//! uses) plus a tree of [`IrNode`]s whose [`Shape`]s come from a small
//! cross-language vocabulary. Nodes that have no cross-language equivalent
//! keep their native grammar kind instead of being forced into the nearest
//! common shape — a C++ `template_declaration` stays distinguishable from a
//! Rust generic function.
//!
//! Error tolerance follows the frontend contract: a malformed region becomes
//! an [`Shape::Error`] node covering its source range and parsing continues.
//! Consumers that segment the tree into units must search recursively and
//! judge each found node by its own subtree, never by the mere presence of an
//! error ancestor: real parsers wrap large healthy regions in error nodes
//! whose ranges are the union of individually intact children.
//!
//! Macros and templates are not expanded in Fast or Structural mode. The IR
//! records definition sites ([`Shape::MacroDef`]) and invocation sites
//! ([`Shape::MacroCall`]) as ordinary nodes so later phases can attach
//! expansion information without changing this schema.
//!
//! Byte ranges are the only positions stored on nodes; line/column rendering
//! is a reporting concern served by the token stream. No position feeds any
//! stable identifier.
//!
//! # Schema versioning
//!
//! [`IR_SCHEMA_VERSION`] is carried on every [`SyntaxIrFile`] so a consumer can
//! tell which schema it holds. It is not an input to any fingerprint or run
//! identity: the frontend version is, and a schema change that alters what a
//! frontend emits moves that version.

use core::fmt;

use crate::discovery::Language;
use crate::frontend::{Diagnostic, Lexeme, Token, UnitKind};

/// Version of the Syntax IR schema, carried per file. Not a fingerprint input.
pub const IR_SCHEMA_VERSION: u32 = 1;

/// Domain and recipe version for syntax signatures.
pub const SYNTAX_SIGNATURE_VERSION: &str = "syntax-signature-v1";

/// The 128-bit content key of one normalized function or method signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureKey([u8; 16]);

impl SignatureKey {
    /// Wrap bytes previously produced by this signature recipe.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Return the raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal form suitable for reports and storage.
    #[must_use]
    pub fn to_hex(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for SignatureKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A canonical, position-free function or method signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// BLAKE3-128 key derived from the language and normalized form.
    pub key: SignatureKey,
    /// Deterministic structured signature text supplied by a frontend.
    pub normalized: String,
}

impl Signature {
    /// Construct a signature and derive its key from one canonical input.
    #[must_use]
    pub fn new(language: Language, normalized: impl Into<String>) -> Self {
        // Frontends own canonicalization (including trivia removal). Keep
        // their structured text byte-for-byte: whitespace can be payload in
        // literals and template arguments, and changing it here would make
        // distinct signatures collide.
        let normalized = normalized.into();
        let mut hasher = blake3::Hasher::new();
        write_signature_part(&mut hasher, SYNTAX_SIGNATURE_VERSION.as_bytes());
        write_signature_part(&mut hasher, language.name().as_bytes());
        write_signature_part(&mut hasher, normalized.as_bytes());
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        Self {
            key: SignatureKey(bytes),
            normalized,
        }
    }
}

fn write_signature_part(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

/// Maximum number of IR nodes on one root-to-leaf path emitted by the bundled
/// structural frontends.
///
/// Frontends stop descending before this budget can be exceeded and preserve
/// the omitted source region as an [`Shape::Error`] leaf. This keeps
/// structural recovery bounded for mechanically generated and adversarial
/// source files.
pub const MAX_IR_DEPTH: usize = 500;

/// A half-open byte range into the source text.
///
/// Ordering is by start then end, which is source order: it exists so ranges
/// can be sorted into a deterministic reporting order, and carries no meaning
/// beyond that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteRange {
    /// Byte offset of the range start.
    pub start: usize,
    /// Byte offset one past the range end.
    pub end: usize,
}

impl ByteRange {
    /// Length of the range in bytes; `0` for a malformed range.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Whether the range covers no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `other` lies entirely within this range.
    #[must_use]
    pub const fn contains(&self, other: &Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }
}

/// The cross-language shape vocabulary.
///
/// Every variant except [`Shape::Native`] means the same thing in all three
/// languages, so structural comparison across files (and, in later phases,
/// across languages) can work on shapes alone. A frontend maps its grammar
/// onto these; whatever does not fit is carried as [`Shape::Native`] with the
/// grammar's own kind name preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// A free function definition.
    Function,
    /// A method definition (function inside an `impl`/class/struct body).
    Method,
    /// A closure or lambda.
    Closure,
    /// A record definition: `struct`, `class`, `union` or `enum`.
    Record,
    /// An implementation or member-definition container (`impl`, class body).
    Impl,
    /// A braced statement block.
    Block,
    /// A loop of any flavour (`for`, `while`, `loop`, do-while).
    Loop,
    /// A two-way conditional (`if`/`else` chain member).
    Branch,
    /// A multi-way conditional (`match`, `switch`).
    Match,
    /// One arm of a multi-way conditional.
    MatchArm,
    /// A function, method or macro-like call expression.
    Call,
    /// An assignment or compound assignment.
    Assign,
    /// A local variable declaration (`let`, C/C++ declaration statement).
    VarDecl,
    /// A `return` (or expression-position tail return).
    Return,
    /// An early loop exit (`break`).
    Break,
    /// A loop continuation (`continue`).
    Continue,
    /// Error propagation or handling (`?` operator, `try`/`catch`).
    Try,
    /// An expression used as a statement, not covered by a finer shape.
    ExprStmt,
    /// A macro or preprocessor definition site.
    MacroDef,
    /// A macro invocation site (not expanded).
    MacroCall,
    /// A region the parser could not interpret. Children may still be intact.
    Error,
    /// A node kept under its native grammar kind because no common shape
    /// applies. The kind name takes part in structural comparison, so two
    /// native nodes match only when their grammars call them the same thing.
    Native(Lexeme),
}

impl Shape {
    /// A stable one-byte tag for this shape, for use as fingerprint input.
    ///
    /// For [`Shape::Native`] the tag alone is not sufficient input: the
    /// native kind name must be hashed alongside it, or all native nodes
    /// would collapse into one shape.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Function => 1,
            Self::Method => 2,
            Self::Closure => 3,
            Self::Record => 4,
            Self::Impl => 5,
            Self::Block => 6,
            Self::Loop => 7,
            Self::Branch => 8,
            Self::Match => 9,
            Self::MatchArm => 10,
            Self::Call => 11,
            Self::Assign => 12,
            Self::VarDecl => 13,
            Self::Return => 14,
            Self::Break => 15,
            Self::Continue => 16,
            Self::Try => 17,
            Self::ExprStmt => 18,
            Self::MacroDef => 19,
            Self::MacroCall => 20,
            Self::Error => 21,
            Self::Native(_) => 22,
        }
    }

    /// The unit kind a node of this shape anchors, or `None` for a shape that
    /// is not a unit. Every mode and frontend names unit kinds through this.
    #[must_use]
    pub const fn unit_kind(&self) -> Option<UnitKind> {
        match self {
            Self::Function => Some(UnitKind::Function),
            Self::Method => Some(UnitKind::Method),
            Self::Impl => Some(UnitKind::Impl),
            Self::Record => Some(UnitKind::Record),
            Self::Closure => Some(UnitKind::Closure),
            _ => None,
        }
    }

    /// Whether this shape opens a lexical scope for alpha renaming.
    ///
    /// This is the structural basis normalization uses to rename identifiers
    /// consistently within — and only within — one scope. The judgement is
    /// syntactic and shared by all three languages: bodies bind, containers
    /// and single statements do not.
    #[must_use]
    pub const fn introduces_scope(&self) -> bool {
        matches!(
            self,
            Self::Function
                | Self::Method
                | Self::Closure
                | Self::Block
                | Self::Loop
                | Self::Branch
                | Self::Match
                | Self::MatchArm
                | Self::Try
        )
    }

    /// Whether nodes of this shape are statements for the purposes of
    /// statement sequences and statement-window fragments.
    #[must_use]
    pub const fn is_statement(&self) -> bool {
        matches!(
            self,
            Self::Loop
                | Self::Branch
                | Self::Match
                | Self::Assign
                | Self::VarDecl
                | Self::Return
                | Self::Break
                | Self::Continue
                | Self::Try
                | Self::ExprStmt
                | Self::MacroCall
        )
    }
}

/// One node of the Syntax IR tree.
///
/// A node covers a contiguous token range (`token_start..token_end` indices
/// into [`SyntaxIrFile::tokens`]) and a contiguous byte range of the source.
/// Children are in source order and lie within their parent's ranges. Nodes
/// destroy their descendants iteratively so dropping a recovered file does not
/// consume stack space proportional to its depth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrNode {
    /// The node's shape.
    pub shape: Shape,
    /// The declared name, when the frontend can recover one (functions,
    /// methods, records, macro definitions).
    pub name: Option<Lexeme>,
    /// Index of the node's first token in the file's token stream.
    pub token_start: usize,
    /// Index one past the node's last token.
    pub token_end: usize,
    /// Source bytes the node covers.
    pub range: ByteRange,
    /// Child nodes in source order.
    pub children: Vec<Self>,
}

impl IrNode {
    /// Number of tokens the node covers; `0` for a malformed range.
    #[must_use]
    pub const fn token_len(&self) -> usize {
        self.token_end.saturating_sub(self.token_start)
    }

    /// Depth-first pre-order traversal over this node and its descendants.
    ///
    /// The traversal is iterative so callers can safely inspect externally
    /// constructed IR too, even when it did not come from a bounded frontend.
    pub fn walk(&self, visit: &mut impl FnMut(&Self)) {
        let mut pending = vec![self];
        while let Some(node) = pending.pop() {
            visit(node);
            pending.extend(node.children.iter().rev());
        }
    }

    /// The children that are statements of this node, in source order.
    ///
    /// This is the one rule deciding what a statement sequence and a statement
    /// window are made of. A child counts when its shape is a statement shape
    /// ([`Shape::is_statement`]) or a [`Shape::Native`] node, which sits in
    /// statement position by construction (C `goto`, a preprocessor
    /// conditional inside a function body).
    ///
    /// A [`Shape::Call`] child counts only when this node is a
    /// [`Shape::Block`]: the frontends emit a call statement (`f(x);`) as a
    /// bare call node directly under its block, while a call under any other
    /// parent is a condition or an operand, not a statement.
    pub fn statement_children(&self) -> impl Iterator<Item = &Self> {
        let in_block = matches!(self.shape, Shape::Block);
        self.children.iter().filter(move |child| {
            child.shape.is_statement()
                || matches!(child.shape, Shape::Native(_))
                || (in_block && matches!(child.shape, Shape::Call))
        })
    }

    /// The sequence of statement children, summarised.
    ///
    /// This is the per-block statement sequence view of the IR: the children
    /// [`Self::statement_children`] selects, each reduced to its
    /// [`StatementSummary`]. Statement windows are cut from the same
    /// selection, so the two views never disagree on what a statement is.
    #[must_use]
    pub fn statement_summaries(&self, tokens: &[Token]) -> Vec<StatementSummary> {
        self.statement_children()
            .map(|child| StatementSummary::of(child, tokens))
            .collect()
    }
}

impl Drop for IrNode {
    fn drop(&mut self) {
        let mut worklist = std::mem::take(&mut self.children);
        while let Some(mut node) = worklist.pop() {
            worklist.append(&mut node.children);
        }
    }
}

/// How many leading tokens of each statement a statement-window hash reads.
pub const SUMMARY_HEAD_TOKENS: usize = 4;

/// A statement reduced to its shape and the span of its tokens.
///
/// The shape carries the rename-invariant signal that aligns two statement
/// sequences; the span is how the text itself is recovered, for the lexical
/// comparison that decides whether aligned statements are actually copies.
///
/// The span is kept rather than the token texts because a compound statement
/// covers its whole body: cloning the texts would cost a copy of the token
/// stream once per level of nesting, while an index pair costs the same
/// whatever the statement contains. It is a position into one file's stream
/// and nothing more — identity in this tool is content-derived, and no
/// fingerprint reads this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementSummary {
    /// Shape tag of the statement (see [`Shape::tag`]).
    pub shape_tag: u8,
    /// Native kind name when the statement is a [`Shape::Native`] node.
    pub native_kind: Option<Lexeme>,
    /// Index of the statement's first token in its file's stream.
    pub token_start: usize,
    /// Index one past the statement's last token in its file's stream.
    pub token_end: usize,
}

impl StatementSummary {
    /// Summarise one node against its file's token stream.
    #[must_use]
    pub fn of(node: &IrNode, tokens: &[Token]) -> Self {
        let native_kind = match &node.shape {
            Shape::Native(kind) => Some(kind.clone()),
            _ => None,
        };
        let token_end = node.token_end.min(tokens.len());
        Self {
            shape_tag: node.shape.tag(),
            native_kind,
            token_start: node.token_start.min(token_end),
            token_end,
        }
    }

    /// The statement's tokens, resolved against the stream it was summarised
    /// from. Empty for any other stream, since the span would not be its own.
    #[must_use]
    pub fn tokens<'a>(&self, tokens: &'a [Token]) -> &'a [Token] {
        tokens.get(self.token_start..self.token_end).unwrap_or(&[])
    }
}

/// The Syntax IR of one source file.
#[derive(Debug, Clone)]
pub struct SyntaxIrFile {
    /// Language the file was parsed as.
    pub language: Language,
    /// Version tag of the structural frontend that produced this IR; a
    /// fingerprint input.
    pub frontend_version: &'static str,
    /// IR schema version this file conforms to.
    pub ir_schema_version: u32,
    /// Tokens in source order, comments and whitespace removed. Same
    /// representation as Fast mode, so token-level normalization is shared.
    pub tokens: Vec<Token>,
    /// Function and method signatures keyed by their exact source range.
    ///
    /// This is a reporting and semantic-evidence side table only. It is not
    /// read by structural or Fast fingerprint construction, so changing a
    /// signature never changes an existing structural identity.
    pub signatures: Vec<(ByteRange, Signature)>,
    /// Top-level IR nodes in source order.
    pub roots: Vec<IrNode>,
    /// Recoverable lexical problems, as in Fast mode.
    pub diagnostics: Vec<Diagnostic>,
    /// Source regions the parser marked as errors. Overlapping nodes are
    /// still emitted; these ranges only lower confidence downstream.
    pub error_ranges: Vec<ByteRange>,
    /// Whether the frontend stopped descending after reaching its structural
    /// depth budget.
    ///
    /// This is deliberately separate from [`Self::error_ranges`]: malformed
    /// source is ordinary recovery, while a depth ceiling means the scan was
    /// intentionally incomplete and must be reported as such.
    pub depth_truncated: bool,
    /// Whether the file is the body of a module its tree declares test-only.
    ///
    /// Not something a parse can answer: the declaration carrying the marker
    /// is in another file, so this is settled once the whole set is known and
    /// left here for the walk that reads a unit's markers to start from. A
    /// frontend leaves it false. See
    /// [`declared_test_modules`](crate::test_code::declared_test_modules).
    pub test_module: bool,
}

impl SyntaxIrFile {
    /// Look up a signature by exact source range.
    #[must_use]
    pub fn signature_for_range(&self, range: ByteRange) -> Option<&Signature> {
        debug_assert!(
            self.signatures.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "SyntaxIrFile.signatures must be strictly source-order sorted"
        );
        self.signatures
            .binary_search_by_key(&(range.start, range.end), |(candidate, _)| {
                (candidate.start, candidate.end)
            })
            .ok()
            .and_then(|index| self.signatures.get(index).map(|(_, signature)| signature))
    }

    /// Depth-first pre-order traversal over every node in the file.
    pub fn walk(&self, visit: &mut impl FnMut(&IrNode)) {
        for root in &self.roots {
            root.walk(visit);
        }
    }

    /// Total number of nodes in the file.
    #[must_use]
    pub fn node_count(&self) -> usize {
        let mut count = 0;
        self.walk(&mut |_| count += 1);
        count
    }

    /// Tokens the parser could not attach to any structure: those inside a
    /// [`Shape::Error`] node that none of its children recovered.
    ///
    /// This is the honest measure of what a parse lost, and
    /// [`error_ranges`](Self::error_ranges) is not. An error-tolerant parser
    /// recovering from one bad construct routinely wraps everything around it
    /// in a single error node: a header whose include guard encloses the file
    /// gets one error region covering every byte of it, with the whole file's
    /// declarations intact inside. Measured over one project's C++ sources,
    /// the error regions covered 13.3% of the bytes while the tokens that
    /// actually failed to parse were 1.82% — the difference is entirely code
    /// the parser did read, sitting inside a region it had to open.
    ///
    /// Nesting is not double-counted: an error node inside another is covered
    /// by its parent's children, so the parent contributes only the gaps
    /// around it and the child contributes its own.
    #[must_use]
    pub fn unaccounted_tokens(&self) -> usize {
        let mut lost = 0;
        self.walk(&mut |node| {
            if matches!(node.shape, Shape::Error) {
                let recovered: usize = node.children.iter().map(IrNode::token_len).sum();
                lost += node.token_len().saturating_sub(recovered);
            }
        });
        lost
    }
}

/// Canonicalize frontend-produced signature entries.
///
/// Entries are returned in strict source order. Exact duplicate entries are
/// collapsed deterministically; if one byte range has unequal signatures,
/// every candidate for that range is discarded because the frontend has no
/// safe way to choose one interpretation. Structural fingerprints never read
/// this side table, so dropping an ambiguous entry is preferable to inventing
/// evidence.
#[must_use]
pub fn canonicalize_signatures(
    mut signatures: Vec<(ByteRange, Signature)>,
) -> Vec<(ByteRange, Signature)> {
    signatures.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.normalized.cmp(&right.1.normalized))
            .then_with(|| left.1.key.cmp(&right.1.key))
    });

    let mut canonical = Vec::with_capacity(signatures.len());
    let mut index = 0;
    while index < signatures.len() {
        let range = signatures[index].0;
        let group_start = index;
        index += 1;
        while index < signatures.len() && signatures[index].0 == range {
            index += 1;
        }
        let candidate = &signatures[group_start].1;
        if signatures[group_start + 1..index]
            .iter()
            .all(|(_, signature)| signature == candidate)
        {
            canonical.push(signatures[group_start].clone());
        }
    }
    canonical
}

/// A Structural-mode parser for one language.
///
/// Like the Fast [`Frontend`](crate::frontend::Frontend), a structural
/// frontend never executes, expands or resolves anything in the target code:
/// it parses text and maps the tree. Malformed input degrades to
/// [`Shape::Error`] nodes plus [`SyntaxIrFile::error_ranges`]. A frontend
/// that reaches its depth budget records the remaining source region in the
/// same way instead of continuing recursive descent.
pub trait StructuralFrontend {
    /// The language this frontend parses.
    fn language(&self) -> Language;

    /// The frontend's version tag, used as a fingerprint input.
    fn frontend_version(&self) -> &'static str;

    /// Parse `source` into a Syntax IR file.
    fn parse(&self, source: &str) -> SyntaxIrFile;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontend::{SourceSpan, TokenKind};

    fn token(text: &str, start_byte: usize) -> Token {
        Token {
            kind: TokenKind::Identifier,
            text: Lexeme::from(text),
            span: SourceSpan {
                start_byte,
                end_byte: start_byte + text.len(),
                start_line: 1,
                start_column: 1,
            },
        }
    }

    fn node(shape: Shape, token_start: usize, token_end: usize) -> IrNode {
        IrNode {
            shape,
            name: None,
            token_start,
            token_end,
            range: ByteRange {
                start: token_start,
                end: token_end,
            },
            children: Vec::new(),
        }
    }

    #[test]
    fn dropping_a_deep_tree_is_iterative() {
        let mut tree = node(Shape::Block, 0, 0);
        for _ in 0..10_000 {
            tree = IrNode {
                shape: Shape::Block,
                name: None,
                token_start: 0,
                token_end: 0,
                range: ByteRange { start: 0, end: 0 },
                children: vec![tree],
            };
        }

        drop(tree);
    }

    #[test]
    fn shape_tags_are_distinct_and_stable() {
        let shapes = [
            Shape::Function,
            Shape::Method,
            Shape::Closure,
            Shape::Record,
            Shape::Impl,
            Shape::Block,
            Shape::Loop,
            Shape::Branch,
            Shape::Match,
            Shape::MatchArm,
            Shape::Call,
            Shape::Assign,
            Shape::VarDecl,
            Shape::Return,
            Shape::Break,
            Shape::Continue,
            Shape::Try,
            Shape::ExprStmt,
            Shape::MacroDef,
            Shape::MacroCall,
            Shape::Error,
            Shape::Native(Lexeme::from("preproc_ifdef")),
        ];
        let mut tags: Vec<u8> = shapes.iter().map(Shape::tag).collect();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), shapes.len(), "shape tags must be distinct");
        // Tag values are part of the fingerprint schema: spot-pin endpoints.
        assert_eq!(Shape::Function.tag(), 1);
        assert_eq!(Shape::Native(Lexeme::from("x")).tag(), 22);
    }

    #[test]
    fn native_nodes_share_a_tag_but_keep_their_kind() {
        let a = Shape::Native(Lexeme::from("preproc_ifdef"));
        let b = Shape::Native(Lexeme::from("using_declaration"));
        assert_eq!(a.tag(), b.tag());
        assert_ne!(a, b, "the kind name still distinguishes native shapes");
    }

    #[test]
    fn scope_and_statement_tables_are_consistent() {
        assert!(Shape::Function.introduces_scope());
        assert!(Shape::Block.introduces_scope());
        assert!(!Shape::Call.introduces_scope());
        assert!(!Shape::Record.introduces_scope());

        assert!(Shape::Return.is_statement());
        assert!(Shape::MacroCall.is_statement());
        assert!(!Shape::Function.is_statement(), "items are not statements");
        assert!(!Shape::Block.is_statement());
    }

    #[test]
    fn byte_range_arithmetic_guards_malformed_input() {
        let range = ByteRange { start: 10, end: 20 };
        assert_eq!(range.len(), 10);
        assert!(!range.is_empty());
        assert!(range.contains(&ByteRange { start: 12, end: 18 }));
        assert!(!range.contains(&ByteRange { start: 5, end: 18 }));

        let malformed = ByteRange { start: 20, end: 10 };
        assert_eq!(malformed.len(), 0);
        assert!(malformed.is_empty());
    }

    #[test]
    fn signatures_are_language_scoped_and_exactly_looked_up() {
        let first = Signature::new(Language::Rust, "rust | params = [i32] | return = ()");
        assert_eq!(first.normalized, "rust | params = [i32] | return = ()");
        let same_text_cpp = Signature::new(Language::Cpp, first.normalized.clone());
        assert_ne!(first.key, same_text_cpp.key);
        assert_eq!(SYNTAX_SIGNATURE_VERSION, "syntax-signature-v1");
        assert_eq!(IR_SCHEMA_VERSION, 1);
        let file = SyntaxIrFile {
            language: Language::Rust,
            frontend_version: "test-v1",
            ir_schema_version: IR_SCHEMA_VERSION,
            tokens: Vec::new(),
            signatures: vec![
                (ByteRange { start: 2, end: 3 }, first.clone()),
                (ByteRange { start: 8, end: 9 }, same_text_cpp),
            ],
            roots: Vec::new(),
            diagnostics: Vec::new(),
            error_ranges: Vec::new(),
            depth_truncated: false,
            test_module: false,
        };
        assert_eq!(
            file.signature_for_range(ByteRange { start: 2, end: 3 }),
            Some(&first)
        );
        assert!(
            file.signature_for_range(ByteRange { start: 2, end: 4 })
                .is_none()
        );
    }

    #[test]
    fn signature_recipe_digest_is_pinned() {
        let signature = Signature::new(Language::Rust, "receiver=free|params=[i32]|return=()");
        assert_eq!(signature.normalized, "receiver=free|params=[i32]|return=()");
        assert_eq!(signature.key.to_hex(), "c32d8883402f5a9c6aa26a437791f51e");
    }

    #[test]
    fn signature_constructor_preserves_literal_whitespace_payload() {
        let with_space = Signature::new(Language::Cpp, r#"return=decltype("a b")"#);
        let without_space = Signature::new(Language::Cpp, r#"return=decltype("ab")"#);
        assert_eq!(with_space.normalized, r#"return=decltype("a b")"#);
        assert_ne!(with_space.key, without_space.key);
    }

    #[test]
    fn signature_canonicalization_keeps_exact_duplicates_and_drops_conflicts() {
        let first = Signature::new(Language::Rust, "rust|receiver=free|return=()");
        let conflicting = Signature::new(Language::Rust, "rust|receiver=free|return=i32");
        let range = ByteRange { start: 10, end: 20 };
        let second_range = ByteRange { start: 30, end: 40 };
        let canonical = canonicalize_signatures(vec![
            (second_range, first.clone()),
            (range, conflicting),
            (range, first.clone()),
            (second_range, first.clone()),
        ]);
        assert_eq!(canonical, vec![(second_range, first)]);
        assert!(canonical.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn changing_signatures_does_not_change_structural_features() {
        let root = IrNode {
            shape: Shape::Function,
            name: None,
            token_start: 0,
            token_end: 0,
            range: ByteRange { start: 0, end: 1 },
            children: Vec::new(),
        };
        let mut with_signature = file_of(vec![root.clone()]);
        with_signature.signatures.push((
            root.range,
            Signature::new(Language::Rust, "rust|params=[]|return=()"),
        ));
        assert_eq!(
            crate::features::extract(&file_of(vec![root])),
            crate::features::extract(&with_signature)
        );
    }

    #[test]
    fn statement_summaries_take_statement_children_in_order() {
        let tokens: Vec<Token> = ["let", "x", "=", "f", "(", ")", "return", "x"]
            .iter()
            .enumerate()
            .map(|(i, text)| token(text, i * 8))
            .collect();

        let mut block = node(Shape::Block, 0, 8);
        block.children = vec![
            node(Shape::VarDecl, 0, 6),
            node(Shape::Function, 0, 0), // nested item: not a statement
            node(Shape::Return, 6, 8),
        ];

        let summaries = block.statement_summaries(&tokens);
        assert_eq!(summaries.len(), 2);
        assert!(
            summaries.iter().all(|s| s.native_kind.is_none()),
            "no native statements in this block"
        );
        assert_eq!(summaries[0].shape_tag, Shape::VarDecl.tag());
        let text = |summary: &StatementSummary| -> Vec<String> {
            summary
                .tokens(&tokens)
                .iter()
                .map(|token| token.text.as_str().to_string())
                .collect()
        };
        assert_eq!(
            text(&summaries[0]),
            vec!["let", "x", "=", "f", "(", ")"],
            "the span covers the whole statement, not just its head"
        );
        assert_eq!(summaries[1].shape_tag, Shape::Return.tag());
        assert_eq!(text(&summaries[1]), vec!["return", "x"]);
    }

    #[test]
    fn call_statements_count_only_directly_under_a_block() {
        let tokens: Vec<Token> = (0..12).map(|i| token("t", i * 8)).collect();
        // `if (ready(x)) { .. }`: the call is the branch's condition.
        let mut branch = node(Shape::Branch, 8, 12);
        branch.children = vec![node(Shape::Call, 9, 11)];
        let mut block = node(Shape::Block, 0, 12);
        block.children = vec![
            node(Shape::Call, 0, 2),
            node(Shape::Call, 2, 4),
            node(Shape::Call, 4, 6),
            node(Shape::Call, 6, 8),
            branch,
        ];

        let tags: Vec<u8> = block
            .statement_summaries(&tokens)
            .iter()
            .map(|summary| summary.shape_tag)
            .collect();
        assert_eq!(
            tags,
            vec![
                Shape::Call.tag(),
                Shape::Call.tag(),
                Shape::Call.tag(),
                Shape::Call.tag(),
                Shape::Branch.tag()
            ],
            "call statements in a block are statements"
        );
        assert!(
            block.children[4].statement_summaries(&tokens).is_empty(),
            "a call in condition position is not a statement"
        );

        // Statement windows read the same selection: five statements give two
        // windows of length four.
        let mut function = node(Shape::Function, 0, 12);
        function.children = vec![block];
        let mut file = file_of(vec![function]);
        file.tokens = tokens;
        let features = crate::features::extract(&file);
        let windows_of_four = features.units[0]
            .windows
            .iter()
            .filter(|window| window.length == 4)
            .count();
        assert_eq!(windows_of_four, 2);
    }

    #[test]
    fn native_children_count_as_statements_in_position() {
        let tokens = vec![token("goto", 0), token("fail", 8)];
        let mut block = node(Shape::Block, 0, 2);
        block.children = vec![IrNode {
            shape: Shape::Native(Lexeme::from("goto_statement")),
            name: None,
            token_start: 0,
            token_end: 2,
            range: ByteRange { start: 0, end: 12 },
            children: Vec::new(),
        }];

        let summaries = block.statement_summaries(&tokens);
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].native_kind,
            Some(Lexeme::from("goto_statement"))
        );
    }

    #[test]
    fn summary_of_out_of_bounds_token_range_is_empty_not_panicking() {
        let tokens = vec![token("x", 0)];
        let stray = node(Shape::ExprStmt, 5, 9);
        let summary = StatementSummary::of(&stray, &tokens);
        assert!(
            summary.tokens(&tokens).is_empty(),
            "{:?}",
            summary.tokens(&tokens)
        );
    }

    #[test]
    fn walk_visits_every_node_pre_order() {
        let mut root = node(Shape::Function, 0, 10);
        let mut block = node(Shape::Block, 1, 9);
        block.children = vec![node(Shape::Return, 2, 4)];
        root.children = vec![block];

        let file = SyntaxIrFile {
            language: Language::Rust,
            frontend_version: "test-v1",
            ir_schema_version: IR_SCHEMA_VERSION,
            tokens: Vec::new(),
            signatures: Vec::new(),
            roots: vec![root],
            diagnostics: Vec::new(),
            error_ranges: Vec::new(),
            depth_truncated: false,
            test_module: false,
        };

        let mut seen = Vec::new();
        file.walk(&mut |n| seen.push(n.shape.tag()));
        assert_eq!(
            seen,
            vec![
                Shape::Function.tag(),
                Shape::Block.tag(),
                Shape::Return.tag()
            ]
        );
        assert_eq!(file.node_count(), 3);
    }

    /// A file whose roots are `roots`, for the traversal tests.
    fn file_of(roots: Vec<IrNode>) -> SyntaxIrFile {
        SyntaxIrFile {
            language: Language::Rust,
            frontend_version: "test-v1",
            ir_schema_version: IR_SCHEMA_VERSION,
            tokens: Vec::new(),
            signatures: Vec::new(),
            roots,
            diagnostics: Vec::new(),
            error_ranges: Vec::new(),
            depth_truncated: false,
            test_module: false,
        }
    }

    #[test]
    fn code_recovered_inside_an_error_node_is_not_counted_as_lost() {
        // The shape an error-tolerant parser actually produces: one error
        // node opened by a construct it could not read, holding everything
        // that followed and parsed cleanly. Counting the node's own extent
        // would call the whole file unreadable.
        let mut wrapper = node(Shape::Error, 0, 100);
        wrapper.children = vec![node(Shape::Function, 3, 60), node(Shape::Function, 60, 100)];
        assert_eq!(
            file_of(vec![wrapper]).unaccounted_tokens(),
            3,
            "only the tokens no child accounts for"
        );
    }

    #[test]
    fn an_error_node_that_recovered_nothing_loses_all_of_it() {
        assert_eq!(
            file_of(vec![node(Shape::Error, 0, 40)]).unaccounted_tokens(),
            40
        );
    }

    #[test]
    fn a_file_the_parser_followed_loses_nothing() {
        let mut function = node(Shape::Function, 0, 20);
        function.children = vec![node(Shape::Block, 4, 20)];
        assert_eq!(file_of(vec![function]).unaccounted_tokens(), 0);
    }

    #[test]
    fn nested_error_nodes_count_their_own_gaps_once() {
        // The inner error is one of the outer's children, so the outer counts
        // only what surrounds it and the inner counts what it failed to
        // recover. Adding both extents would report more than the file holds.
        let mut inner = node(Shape::Error, 40, 60);
        inner.children = vec![node(Shape::Return, 45, 55)];
        let mut outer = node(Shape::Error, 0, 100);
        outer.children = vec![node(Shape::Function, 0, 40), inner];
        assert_eq!(
            file_of(vec![outer]).unaccounted_tokens(),
            40 + 10,
            "the outer's trailing gap plus the inner's own"
        );
    }
}
