//! Format-neutral artifact parsing boundary and intermediate representation.
//!
//! This crate owns no source-analysis dependency. Format backends turn bytes
//! into [`ArtifactIr`]; common metrics can then operate on that IR without
//! knowing whether it came from WebAssembly, ELF, or a later format.
//!
//! Each format backend sits behind a feature of the same name, so a caller
//! that reads one format does not build the parsers for the others. The
//! `archive` feature turns on the four backends it delegates members to.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

#[cfg(feature = "archive")]
pub mod archive;
pub mod compression;
pub mod dwarf;
#[cfg(feature = "elf")]
pub mod elf;
mod identity;
#[cfg(feature = "macho")]
pub mod macho;
pub mod metrics;
pub mod native;
pub mod ownership;
#[cfg(feature = "pe")]
pub mod pe;
pub mod short_name;
pub mod stem;
pub mod support;
pub mod symbols;
#[cfg(feature = "wasm")]
pub mod wasm;
pub mod x86;

pub use support::{
    FORMAT_SUPPORT, FormatSupport, SourceAttribution, SourceEvidence, extension_table,
    format_support,
};

/// Version of the artifact IR document.
pub const ARTIFACT_IR_SCHEMA_VERSION: &str = "artifact-ir-v1";

/// Version of the fingerprint recipe for parsed artifact entities.
pub const ARTIFACT_FINGERPRINT_VERSION: &str = "artifact-fingerprint-v1";

/// JSON uses base64 strings for opaque artifact payloads rather than one
/// number per byte, while binary serde formats retain their usual byte form.
/// Serde adapter for base64-encoded artifact byte payloads.
pub mod base64_bytes {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialize bytes as one base64 string.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error when it cannot write the string.
    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    /// Deserialize one base64 string to its bytes.
    ///
    /// # Errors
    ///
    /// Returns the deserializer's error for a non-string or invalid base64 payload.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(serde::de::Error::custom)
    }
}

/// A binary container format that codehelion recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArtifactFormat {
    /// A WebAssembly core module.
    ///
    /// The component encoding starts with the same magic and is recognised
    /// here, but no backend parses it: a component input is refused with
    /// [`ArtifactError::Unsupported`] rather than read as a module.
    Wasm,
    /// An ELF executable, shared library, or relocatable object.
    Elf,
    /// A Mach-O executable, dynamic library, or relocatable object.
    MachO,
    /// A PE image or COFF relocatable object.
    PeCoff,
    /// A static archive.
    Archive,
}

impl ArtifactFormat {
    /// Stable format label used in reports and fingerprint inputs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wasm => "wasm",
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::PeCoff => "pe-coff",
            Self::Archive => "archive",
        }
    }
}

impl fmt::Display for ArtifactFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl Serialize for ArtifactFormat {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for ArtifactFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "wasm" => Ok(Self::Wasm),
            "elf" => Ok(Self::Elf),
            "macho" => Ok(Self::MachO),
            "pe-coff" => Ok(Self::PeCoff),
            "archive" => Ok(Self::Archive),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["wasm", "elf", "macho", "pe-coff", "archive"],
            )),
        }
    }
}

/// Information a format backend could establish without guessing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent facts a backend may establish.
pub struct ArtifactCapabilities {
    /// Whether symbol or function boundaries are available.
    pub symbols: bool,
    /// Whether direct call edges are available.
    pub call_graph: bool,
    /// Whether source locations or mappings are available.
    pub source_mapping: bool,
    /// Whether debug information was present but could not be decoded safely.
    pub debug_info_unreadable: bool,
    /// Whether this artifact's instruction architecture has a normalizer.
    pub normalized_duplicates: bool,
    /// Whether the parser established independently sized data regions.
    pub independent_data_segments: bool,
    /// Whether relocations are available.
    pub relocations: bool,
    /// Whether data segments can be independently inspected.
    pub data_segments: bool,
}

/// The stable content fingerprint of an artifact or entity inside one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArtifactFingerprint([u8; 16]);

impl ArtifactFingerprint {
    /// Hash `bytes` under a domain that keeps artifact identities apart from
    /// source-audit fingerprints.
    #[must_use]
    pub fn from_content(domain: &str, bytes: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ARTIFACT_FINGERPRINT_VERSION.as_bytes());
        hasher.update(&(domain.len() as u64).to_le_bytes());
        hasher.update(domain.as_bytes());
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
        let mut fingerprint = [0_u8; 16];
        fingerprint.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        Self(fingerprint)
    }

    /// Raw fingerprint bytes for persistence.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }

    /// Lowercase hexadecimal representation used in reports.
    #[must_use]
    pub fn to_hex(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for ArtifactFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// One parsed artifact, independent of the container that supplied it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIr {
    /// Version of this document's shape.
    pub schema_version: String,
    /// Container format that supplied this IR.
    pub format: ArtifactFormat,
    /// Facts that the parser could establish for this individual input.
    pub capabilities: ArtifactCapabilities,
    /// Stable identity of the complete byte input.
    pub fingerprint: ArtifactFingerprint,
    /// Input length measured directly from the byte stream.
    pub observed_bytes: u64,
    /// Compressed lengths of the complete byte input, measured when requested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compressed_sizes: Vec<compression::CompressedSize>,
    /// Encoded bytes of the WebAssembly debug sections, headers included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_section_bytes: Option<u64>,
    /// Architecture selected from the parsed input, when the format exposes one.
    ///
    /// A universal Mach-O records its explicitly selected slice here. Ordinary
    /// single-architecture inputs also retain their parser-observed architecture.
    pub architecture: Option<String>,
    /// Architectures deliberately not parsed from a universal container.
    ///
    /// This is display evidence, not a stable identity or a claim that the
    /// skipped slices are semantically equivalent to the selected one.
    pub skipped_architectures: Vec<String>,
    /// Parsed sections, when the format exposes them.
    pub sections: Vec<ArtifactSection>,
    /// Object members when this artifact is an archive.
    ///
    /// Ordinary containers leave this empty. Archive members retain their own
    /// content identity and parser outcome even though their parsed facts are
    /// also flattened into this IR for the format-neutral metrics layer.
    pub archive_members: Vec<ArtifactArchiveMember>,
    /// Declared imports, when the format exposes them.
    pub imports: Vec<ArtifactImport>,
    /// Parsed functions or symbols.
    pub symbols: Vec<ArtifactSymbol>,
    /// Parser-established entry points in the local symbol identity space.
    pub entry_points: Vec<ArtifactFingerprint>,
    /// Functions retained by an indirect-dispatch table or equivalent parser
    /// evidence. These are roots for conservative reachability, not IDs.
    pub indirect_references: Vec<ArtifactFingerprint>,
    /// Direct and unresolved call relations.
    pub calls: Vec<ArtifactCall>,
    /// Relocation anchors, when a format preserves them.
    pub relocations: Vec<ArtifactRelocation>,
    /// Source-map references the artifact itself declares.
    pub source_mappings: Vec<ArtifactSourceMapping>,
    /// Independent data regions that can participate in duplicate detection.
    pub data_segments: Vec<ArtifactDataSegment>,
}

impl ArtifactIr {
    /// Start an IR for `bytes`; backends add only facts they actually parsed.
    #[must_use]
    pub fn empty(format: ArtifactFormat, bytes: &[u8]) -> Self {
        Self {
            schema_version: ARTIFACT_IR_SCHEMA_VERSION.to_owned(),
            format,
            capabilities: ArtifactCapabilities::default(),
            fingerprint: ArtifactFingerprint::from_content("artifact", bytes),
            observed_bytes: bytes.len() as u64,
            compressed_sizes: Vec::new(),
            debug_section_bytes: None,
            architecture: None,
            skipped_architectures: Vec::new(),
            sections: Vec::new(),
            archive_members: Vec::new(),
            imports: Vec::new(),
            symbols: Vec::new(),
            entry_points: Vec::new(),
            indirect_references: Vec::new(),
            calls: Vec::new(),
            relocations: Vec::new(),
            source_mappings: Vec::new(),
            data_segments: Vec::new(),
        }
    }

    /// What this IR measures, as one comparable key.
    #[must_use]
    pub fn slice_key(&self) -> ArtifactSliceKey<'_> {
        ArtifactSliceKey {
            format: self.format,
            architecture: self.architecture.as_deref(),
            universal_slice: !self.skipped_architectures.is_empty(),
        }
    }

    /// Identity of the measured slice, for naming a stored analysis or
    /// measurement.
    ///
    /// A whole input keeps [`Self::fingerprint`]. A slice of a universal
    /// container folds the selected architecture into the container identity,
    /// so two slices of one container never share an identity.
    #[must_use]
    pub fn slice_fingerprint(&self) -> ArtifactFingerprint {
        let key = self.slice_key();
        if !key.universal_slice {
            return self.fingerprint;
        }
        let mut input = self.fingerprint.as_bytes().to_vec();
        input.extend_from_slice(key.architecture.unwrap_or_default().as_bytes());
        ArtifactFingerprint::from_content("artifact-slice", &input)
    }
}

/// The measurement subject one IR describes: its container format, the
/// architecture parsed from it, and whether that is one slice of a universal
/// container.
///
/// Two artifacts are the same measurement subject only when their keys are
/// equal; their contents may differ, which is what a comparison measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactSliceKey<'a> {
    /// Container format that supplied the IR.
    pub format: ArtifactFormat,
    /// Architecture selected from or observed in the input, when known.
    pub architecture: Option<&'a str>,
    /// Whether other architectures of a universal container were skipped, in
    /// which case container-level byte counts cover more than this slice.
    pub universal_slice: bool,
}

impl fmt::Display for ArtifactSliceKey<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.format.name())?;
        if let Some(architecture) = self.architecture {
            write!(formatter, " {architecture}")?;
        }
        if self.universal_slice {
            formatter.write_str(" (slice of a universal container)")?;
        }
        Ok(())
    }
}

/// One object member observed inside a static archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactArchiveMember {
    /// Archive-provided member name, preserved only as display evidence.
    pub name: String,
    /// Content-derived identity of this member's bytes.
    pub fingerprint: ArtifactFingerprint,
    /// Byte offset of the member data in the archive, never an identity input.
    ///
    /// `None` for a thin member, which declares a path instead of carrying
    /// bytes: there is no position in this archive for it to sit at, and a
    /// zero there is a position rather than an absence.
    pub offset: Option<u64>,
    /// Member byte length observed in the archive.
    ///
    /// `None` for a thin member, for the same reason: the length of a file the
    /// archive only names is not something this parse observed, and no length
    /// is not a length of zero.
    pub size: Option<u64>,
    /// Container format recognised inside this member, when any.
    pub format: Option<ArtifactFormat>,
    /// Whether this member is thin and therefore has no local bytes to parse.
    pub thin: bool,
    /// Parser failure or deliberate non-support for this individual member.
    ///
    /// This retains a partial archive result rather than hiding unsupported or
    /// malformed member bytes behind a successful outer container parse.
    pub parse_error: Option<String>,
}

/// One named or numbered region of an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSection {
    /// A format-provided name, when one exists.
    pub name: Option<String>,
    /// Offset in the input byte stream.
    pub offset: u64,
    /// Length in bytes.
    pub size: u64,
    /// Whether executable code resides in this section.
    pub executable: bool,
}

/// A dependency the artifact declares without requiring it to be loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactImport {
    /// Importing module or library namespace, when the format uses one.
    pub module: Option<String>,
    /// Imported item name, when supplied by the format.
    pub name: Option<String>,
    /// Declared kind of the imported item.
    pub kind: ArtifactImportKind,
}

/// Kind of an [`ArtifactImport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactImportKind {
    /// Callable import.
    Function,
    /// Table import.
    Table,
    /// Linear-memory import.
    Memory,
    /// Global-value import.
    Global,
    /// Exception tag import.
    Tag,
    /// A format-specific kind that this IR version does not classify further.
    Other,
}

/// A function or symbol extracted from an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSymbol {
    /// Stable identity built from semantic name, normalized body, and section.
    pub fingerprint: ArtifactFingerprint,
    /// Demangled name when a format supplied one.
    pub name: Option<String>,
    /// Whether the container declares this symbol as externally reachable.
    pub exported: bool,
    /// Section index is display-only; it is never used as an identity.
    pub section: Option<u32>,
    /// Start offset in the artifact.
    pub offset: u64,
    /// Observed or conservatively inferred byte size.
    pub size: u64,
    /// Whether `size` was inferred rather than provided by the format.
    pub size_inferred: bool,
    /// Exact code bytes, when a boundary could be established.
    #[serde(with = "base64_bytes")]
    pub code: Vec<u8>,
    /// Versioned normalized instruction stream, when decoding is supported.
    pub normalized: Option<NormalizedInstructions>,
    /// Content identity of this symbol's own instruction bytes, immediates
    /// included.
    ///
    /// [`Self::normalized`] drops every immediate, and [`Self::fingerprint`]
    /// is built from that stream, so two builds whose constants or LEB128
    /// widths differ carry one identity. This second identity keeps the
    /// immediates and leaves out only the container-local indices that
    /// renumber when a neighbouring definition is inserted or removed, which
    /// is what lets a before/after comparison see a body that changed without
    /// seeing one that merely moved.
    ///
    /// It is `None` for a backend that does not decode operands, and a
    /// consumer that finds it absent on either side has no evidence about the
    /// immediates rather than evidence that they are equal.
    #[serde(default)]
    pub body_fingerprint: Option<ArtifactFingerprint>,
    /// Inline source locations, when debug information established them.
    pub inline_stack: Vec<ArtifactInlineFrame>,
    /// Content identity used for comparisons, present when `fingerprint`
    /// distinguishes copies or includes an archive member identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_fingerprint: Option<ArtifactFingerprint>,
    /// Whether `fingerprint` needed this symbol's position in the file,
    /// because its content, callers and callees match another symbol's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_by_order: bool,
}

impl ArtifactSymbol {
    /// The identity a comparison pairs by: shared by every copy of one body.
    #[must_use]
    pub const fn content_identity(&self) -> ArtifactFingerprint {
        match self.content_fingerprint {
            Some(content) => content,
            None => self.fingerprint,
        }
    }
}

/// One source frame associated with an inlined artifact symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInlineFrame {
    /// Debug metadata family that established this location.
    pub evidence_kind: ArtifactSourceLocationEvidenceKind,
    /// Source file or source-map URL supplied by debug metadata.
    pub source: String,
    /// One-based source line, when supplied.
    pub line: Option<u32>,
    /// One-based source column, when supplied.
    pub column: Option<u32>,
}

/// Debug metadata family that established one artifact source location.
///
/// This is evidence provenance, not an artifact or source identity. The
/// correlation layer preserves it so a PDB-derived location is never reported
/// as DWARF evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactSourceLocationEvidenceKind {
    /// DWARF debug metadata established the source location.
    Dwarf,
    /// PDB debug metadata established the source location.
    Pdb,
}

/// A versioned representation used for normalized duplicate detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedInstructions {
    /// Version of the format-specific normalization recipe.
    pub version: String,
    /// Normalized instruction bytes or tokens.
    pub bytes: Vec<u8>,
}

/// One relation from a caller to a direct target or an unresolved dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCall {
    /// Caller symbol fingerprint.
    pub caller: ArtifactFingerprint,
    /// A direct target, when the format makes one provable.
    pub target: Option<ArtifactFingerprint>,
    /// Why no exact target is asserted.
    pub unresolved: Option<UnresolvedCall>,
}

/// A relocation anchor retained as parsed evidence rather than a stable ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRelocation {
    /// Section index used only to locate this parser observation.
    pub section: Option<u32>,
    /// Offset in the artifact byte stream.
    pub offset: u64,
    /// Parser-provided relocation kind label.
    pub kind: String,
    /// Display target, when the format makes one available.
    pub target: Option<String>,
}

/// A source-map reference declared by an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSourceMapping {
    /// URL or path declared by the artifact, without fetching it.
    pub uri: String,
}

/// A conservative reason a call edge has no direct target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedCall {
    /// A WebAssembly indirect call whose possible targets require table flow.
    IndirectTable,
    /// A direct call whose target is imported rather than defined in this
    /// artifact, so there is no local symbol fingerprint to reference.
    ExternalImport,
    /// A native indirect call through a register or memory location.
    NativeIndirect,
    /// A relocation or symbol target was unavailable.
    MissingRelocation,
}

/// A data region eligible for exact duplicate analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDataSegment {
    /// Stable identity of the segment's bytes.
    pub fingerprint: ArtifactFingerprint,
    /// Source section, when known.
    pub section: Option<u32>,
    /// Offset in the artifact.
    pub offset: u64,
    /// Bytes as observed; later storage may deduplicate the payload.
    #[serde(with = "base64_bytes")]
    pub bytes: Vec<u8>,
}

/// A parser failure that preserves the source artifact and never executes it.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArtifactError {
    /// The bytes do not belong to this backend's format.
    #[error("expected {expected} input")]
    WrongFormat {
        /// Format the backend handles.
        expected: ArtifactFormat,
    },
    /// The bytes were recognised but could not be safely parsed.
    #[error("malformed {format} input: {message}")]
    Malformed {
        /// Recognised binary format.
        format: ArtifactFormat,
        /// Parser-provided error explanation.
        message: String,
    },
    /// The bytes belong to a recognised format but to an encoding inside it
    /// that no backend parses, such as a WebAssembly component or an archive
    /// nested in another archive.
    #[error("{format} is recognised but not supported")]
    Unsupported {
        /// Format the bytes were recognised as.
        format: ArtifactFormat,
    },
}

/// Format-specific parser isolated behind a common Artifact IR boundary.
pub trait ArtifactBackend: Send + Sync {
    /// Format this backend accepts.
    fn format(&self) -> ArtifactFormat;

    /// Whether `bytes` begin with this format's magic number.
    fn detects(&self, bytes: &[u8]) -> bool;

    /// Parse bytes without executing the artifact.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::WrongFormat`] for input with another magic and
    /// [`ArtifactError::Malformed`] for a recognised but invalid input.
    fn parse(&self, bytes: &[u8]) -> Result<ArtifactIr, ArtifactError>;

    /// Facts this backend can potentially provide for a well-formed input.
    ///
    /// The answer is an upper bound over every parse entry point the backend
    /// offers: a field is true when some well-formed input makes [`parse`] or
    /// any public `parse_with_*` set it, including the paths that take a debug
    /// companion or infer a region for a stripped image. A caller branching on
    /// it therefore never skips evidence a parse would have produced. The
    /// answer does not depend on any input, and
    /// [`ArtifactCapabilities::debug_info_unreadable`] is an observation about
    /// one parse rather than a declared ability, so it stays false here.
    ///
    /// Every implementation returns its row from [`format_support`], so this
    /// declaration, the format extension table, and the report guidance about
    /// what to supply for a format all read one definition.
    ///
    /// [`parse`]: ArtifactBackend::parse
    fn capabilities(&self) -> ArtifactCapabilities;
}

/// Recognise supported and planned artifact formats from their magic bytes.
#[must_use]
pub fn detect_format(bytes: &[u8]) -> Option<ArtifactFormat> {
    if bytes.starts_with(b"\0asm") {
        Some(ArtifactFormat::Wasm)
    } else if bytes.starts_with(b"\x7fELF") {
        Some(ArtifactFormat::Elf)
    } else if bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbf])
    {
        Some(ArtifactFormat::MachO)
    } else if bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n") {
        Some(ArtifactFormat::Archive)
    } else if is_pe_coff(bytes) {
        Some(ArtifactFormat::PeCoff)
    } else {
        None
    }
}

/// Whether the input starts as a supported PE image or COFF object.
///
/// `MZ` alone also names historical DOS executables, so treating it as PE/COFF
/// would promise a backend for bytes the parser cannot read. COFF has no DOS
/// header; its file-header machine value is the only inexpensive dispatch fact.
pub(crate) fn is_pe_coff(bytes: &[u8]) -> bool {
    if is_coff_machine(bytes) {
        return true;
    }
    let Some(offset_bytes) = bytes.get(0x3c..0x40) else {
        return false;
    };
    let offset = u32::from_le_bytes(offset_bytes.try_into().unwrap_or([0; 4]));
    usize::try_from(offset)
        .ok()
        .and_then(|offset| bytes.get(offset..offset.saturating_add(4)))
        == Some(b"PE\0\0".as_slice())
}

/// Whether the input opens with a COFF file header this crate dispatches on.
///
/// The machine field is one little-endian word, so only a byte pair that
/// decodes to an assigned `IMAGE_FILE_MACHINE_*` value is COFF evidence. A
/// reversed pair such as `AA 64` decodes to the unassigned `0x64aa` and names
/// no machine, so it stays unrecognised instead of being claimed and then
/// rejected by the parser.
///
/// This predicate is the single definition behind both format dispatch and
/// [`ArtifactBackend::detects`], so the two never disagree about a pair.
pub(crate) fn is_coff_machine(bytes: &[u8]) -> bool {
    // 0x014c i386, 0x8664 x86-64, 0xaa64 AArch64.
    matches!(bytes.get(..2), Some([0x4c, 0x01] | [0x64, 0x86 | 0xaa]))
}

/// The label an IR records for an instruction architecture the object parser
/// observed, or `None` when the parser could not name one.
///
/// Common architectures keep their conventional toolchain names; any other
/// takes the parser's own variant name, so two distinct architectures never
/// share a label.
#[cfg(any(feature = "elf", feature = "macho", feature = "pe"))]
pub(crate) fn architecture_label(architecture: object::Architecture) -> Option<String> {
    let label = match architecture {
        object::Architecture::Unknown => return None,
        object::Architecture::Aarch64 => "aarch64",
        object::Architecture::Arm => "arm",
        object::Architecture::I386 => "i386",
        object::Architecture::X86_64 => "x86_64",
        object::Architecture::PowerPc => "powerpc",
        object::Architecture::PowerPc64 => "powerpc64",
        other => return Some(format!("{other:?}").to_ascii_lowercase()),
    };
    Some(label.to_owned())
}

/// One format's reader, an input it parses, and the magic that makes an
/// arbitrary byte string look like one of its own.
///
/// Supplied by the module that owns the format, because only it knows what a
/// valid input for it looks like, and read by the one property below.
#[cfg(test)]
pub(crate) struct FormatUnderTest {
    /// The backend that reads the format.
    pub(crate) backend: &'static dyn ArtifactBackend,
    /// An input the backend parses, which the property damages.
    pub(crate) valid: Vec<u8>,
    /// Byte strings the format is recognised by.
    pub(crate) magics: &'static [&'static [u8]],
}

/// The reader this build carries for one format, or `None` when the feature
/// that carries it is off.
///
/// Matched exhaustively: a format added to [`ArtifactFormat`] stops this
/// compiling until it says which backend reads it and what a valid input for
/// it looks like. That is what puts a new backend under the property below —
/// wiring it up by hand per module is how the previous five came to be five
/// copies of one test that a sixth backend could silently not join.
#[cfg(test)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the None arms are the builds where a format's feature is off, which a full-feature check does not compile"
)]
fn under_test(format: ArtifactFormat) -> Option<FormatUnderTest> {
    match format {
        #[cfg(feature = "wasm")]
        ArtifactFormat::Wasm => Some(wasm::under_test()),
        #[cfg(not(feature = "wasm"))]
        ArtifactFormat::Wasm => None,
        #[cfg(feature = "elf")]
        ArtifactFormat::Elf => Some(elf::under_test()),
        #[cfg(not(feature = "elf"))]
        ArtifactFormat::Elf => None,
        #[cfg(feature = "macho")]
        ArtifactFormat::MachO => Some(macho::under_test()),
        #[cfg(not(feature = "macho"))]
        ArtifactFormat::MachO => None,
        #[cfg(feature = "pe")]
        ArtifactFormat::PeCoff => Some(pe::under_test()),
        #[cfg(not(feature = "pe"))]
        ArtifactFormat::PeCoff => None,
        #[cfg(feature = "archive")]
        ArtifactFormat::Archive => Some(archive::under_test()),
        #[cfg(not(feature = "archive"))]
        ArtifactFormat::Archive => None,
    }
}

/// Check that `backend` answers for `bytes` instead of unwinding.
///
/// Every backend promises an answer for any byte string: either an IR for its
/// own format, or a refusal that says whether the input belongs to it. All
/// three refusals qualify — bytes with another magic, bytes this format cannot
/// be read from, and bytes belonging to an encoding inside this format that no
/// backend parses. What none of them may do is name a format the backend does
/// not handle: a refusal is a statement about the reader as much as about the
/// input, and one naming somebody else's format sends a caller to a backend
/// that never saw these bytes.
///
/// The refusal is taken apart exhaustively, so a fourth kind of refusal has to
/// say which format it names rather than falling into a catch-all that reads
/// every unfamiliar refusal as a backend failing to answer.
///
/// This returns the failure text a property test reports, so generated input
/// whose result is discarded cannot make the property pass by accident.
#[cfg(test)]
pub(crate) fn check_parse_answers(
    backend: &dyn ArtifactBackend,
    bytes: &[u8],
) -> Result<(), String> {
    let refusal =
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| backend.parse(bytes))) {
            Ok(Ok(ir)) if ir.format == backend.format() => return Ok(()),
            Ok(Ok(ir)) => {
                return Err(format!(
                    "{} backend answered with {} IR",
                    backend.format(),
                    ir.format
                ));
            }
            Ok(Err(refusal)) => refusal,
            Err(_) => return Err(format!("{} backend panicked", backend.format())),
        };
    let named = match &refusal {
        ArtifactError::WrongFormat { expected } => *expected,
        ArtifactError::Malformed { format, .. } | ArtifactError::Unsupported { format } => *format,
    };
    if named == backend.format() {
        Ok(())
    } else {
        Err(format!("{} backend answered: {refusal}", backend.format()))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn bare_symbol(fingerprint: ArtifactFingerprint) -> ArtifactSymbol {
        ArtifactSymbol {
            fingerprint,
            name: None,
            exported: false,
            section: None,
            offset: 0,
            size: 0,
            size_inferred: false,
            code: Vec::new(),
            normalized: None,
            body_fingerprint: None,
            inline_stack: Vec::new(),
            content_fingerprint: None,
            identity_by_order: false,
        }
    }

    #[test]
    fn content_identity_falls_back_to_the_fingerprint() {
        let own = ArtifactFingerprint::from_content("test", b"own");
        let content = ArtifactFingerprint::from_content("test", b"content");
        let mut symbol = bare_symbol(own);
        assert_eq!(symbol.content_identity(), own);
        symbol.content_fingerprint = Some(content);
        assert_eq!(symbol.content_identity(), content);
    }

    #[test]
    fn identity_fields_default_when_absent_and_are_not_written_when_default() {
        let symbol = bare_symbol(ArtifactFingerprint::from_content("test", b"own"));
        let mut value = serde_json::to_value(&symbol).expect("serialize");
        let object = value.as_object_mut().expect("object");
        assert!(!object.contains_key("content_fingerprint"));
        assert!(!object.contains_key("identity_by_order"));
        let back: ArtifactSymbol = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back, symbol);
        assert_eq!(back.content_fingerprint, None);
        assert!(!back.identity_by_order);
    }

    #[test]
    fn magic_detection_distinguishes_supported_planned_and_unknown_inputs() {
        let mut pe = [0_u8; 68];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        assert_eq!(
            detect_format(b"\0asm\x01\0\0\0"),
            Some(ArtifactFormat::Wasm)
        );
        assert_eq!(detect_format(b"\x7fELF\x02"), Some(ArtifactFormat::Elf));
        assert_eq!(
            detect_format(b"\xcf\xfa\xed\xfe"),
            Some(ArtifactFormat::MachO)
        );
        assert_eq!(
            detect_format(b"\xca\xfe\xba\xbe"),
            Some(ArtifactFormat::MachO)
        );
        assert_eq!(detect_format(&pe), Some(ArtifactFormat::PeCoff));
        assert_eq!(detect_format(&[0x64, 0x86]), Some(ArtifactFormat::PeCoff));
        assert_eq!(detect_format(&[0x64, 0xaa]), Some(ArtifactFormat::PeCoff));
        assert_eq!(detect_format(&[0x4c, 0x01]), Some(ArtifactFormat::PeCoff));
        assert_eq!(detect_format(b"MZ\x90\0"), None);
        assert_eq!(detect_format(b"!<arch>\n"), Some(ArtifactFormat::Archive));
        assert_eq!(detect_format(b"!<thin>\n"), Some(ArtifactFormat::Archive));
        assert_eq!(detect_format(b"not an artifact"), None);
    }

    /// A backend that refuses everything, with the refusal it is built from.
    struct Refusing(ArtifactError);

    impl ArtifactBackend for Refusing {
        fn format(&self) -> ArtifactFormat {
            ArtifactFormat::Wasm
        }

        fn detects(&self, _bytes: &[u8]) -> bool {
            true
        }

        fn parse(&self, _bytes: &[u8]) -> Result<ArtifactIr, ArtifactError> {
            Err(match &self.0 {
                ArtifactError::WrongFormat { expected } => ArtifactError::WrongFormat {
                    expected: *expected,
                },
                ArtifactError::Malformed { format, message } => ArtifactError::Malformed {
                    format: *format,
                    message: message.clone(),
                },
                ArtifactError::Unsupported { format } => {
                    ArtifactError::Unsupported { format: *format }
                }
            })
        }

        fn capabilities(&self) -> ArtifactCapabilities {
            ArtifactCapabilities::default()
        }
    }

    /// Refusing to read an encoding is an answer; refusing in somebody else's
    /// name is not, whichever kind of refusal it is.
    #[test]
    fn a_refusal_answers_only_when_it_names_the_format_the_backend_handles() {
        for own in [
            ArtifactError::WrongFormat {
                expected: ArtifactFormat::Wasm,
            },
            ArtifactError::Malformed {
                format: ArtifactFormat::Wasm,
                message: "truncated section".to_string(),
            },
            ArtifactError::Unsupported {
                format: ArtifactFormat::Wasm,
            },
        ] {
            assert_eq!(check_parse_answers(&Refusing(own), b"anything"), Ok(()));
        }
        for other in [
            ArtifactError::WrongFormat {
                expected: ArtifactFormat::Elf,
            },
            ArtifactError::Malformed {
                format: ArtifactFormat::Elf,
                message: "truncated section".to_string(),
            },
            ArtifactError::Unsupported {
                format: ArtifactFormat::Elf,
            },
        ] {
            assert!(check_parse_answers(&Refusing(other), b"anything").is_err());
        }
    }

    // Every backend this build carries answers for arbitrary, damaged and
    // falsely-prefixed input instead of unwinding.
    //
    // One property over every format rather than a copy of it per module: the
    // backends come from an exhaustive match on the format, and the formats
    // come from the same table the support document is generated from, so a
    // backend added later is under this without anyone wiring it up.
    //
    // Four shapes per format, because a random byte string almost never
    // reaches a parser's interesting paths: the arbitrary bytes themselves, a
    // valid input with one bit flipped, a valid input cut short, and the
    // arbitrary bytes behind each of the format's own magics.
    proptest::proptest! {
        #[test]
        fn every_backend_answers_for_arbitrary_damaged_and_prefixed_bytes(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
            position in proptest::prelude::any::<proptest::sample::Index>(),
            mask in 1_u8..=u8::MAX,
            cut in proptest::prelude::any::<proptest::sample::Index>(),
        ) {
            for row in &FORMAT_SUPPORT {
                let Some(subject) = under_test(row.format) else {
                    continue;
                };
                let mut flipped = subject.valid.clone();
                let at = position.index(flipped.len());
                flipped[at] ^= mask;
                let truncated = subject.valid[..cut.index(subject.valid.len())].to_vec();
                let mut inputs = vec![bytes.clone(), flipped, truncated];
                for magic in subject.magics {
                    let mut prefixed = (*magic).to_vec();
                    prefixed.extend(&bytes);
                    inputs.push(prefixed);
                }
                for input in &inputs {
                    if let Err(failure) = check_parse_answers(subject.backend, input) {
                        return Err(proptest::test_runner::TestCaseError::fail(failure));
                    }
                }
            }
        }
    }

    /// A machine word is little-endian, so a reversed pair names no machine.
    ///
    /// Claiming such a pair would let any file that happens to start with it
    /// be announced as PE/COFF and then rejected by the parser, and would put
    /// that same wrong format on an archive member's provenance.
    #[test]
    fn a_reversed_machine_word_is_not_claimed_as_a_coff_header() {
        assert_eq!(detect_format(&[0xaa, 0x64]), None);
        assert_eq!(detect_format(&[0x86, 0x64]), None);
        assert_eq!(detect_format(&[0x01, 0x4c]), None);
        assert!(!is_coff_machine(&[0xaa, 0x64]));
        assert!(!is_coff_machine(&[0x64]));
        assert!(!is_coff_machine(&[]));
    }

    #[test]
    fn artifact_identity_is_content_based_and_format_ir_starts_empty() {
        assert_eq!(ARTIFACT_IR_SCHEMA_VERSION, "artifact-ir-v1");
        let wasm = ArtifactIr::empty(ArtifactFormat::Wasm, b"\0asm\x01\0\0\0");
        let same = ArtifactIr::empty(ArtifactFormat::Wasm, b"\0asm\x01\0\0\0");
        let changed = ArtifactIr::empty(ArtifactFormat::Wasm, b"\0asm\x01\0\0\x01");
        assert_eq!(wasm.schema_version, ARTIFACT_IR_SCHEMA_VERSION);
        assert_eq!(wasm.observed_bytes, 8);
        assert_eq!(wasm.fingerprint, same.fingerprint);
        assert_ne!(wasm.fingerprint, changed.fingerprint);
        assert!(wasm.symbols.is_empty(), "symbols: {:?}", wasm.symbols);
    }

    fn macho(container: &[u8], architecture: &str, skipped: &[&str]) -> ArtifactIr {
        let mut ir = ArtifactIr::empty(ArtifactFormat::MachO, container);
        ir.architecture = Some(architecture.to_owned());
        ir.skipped_architectures = skipped.iter().map(|&label| label.to_owned()).collect();
        ir
    }

    #[test]
    fn slice_keys_are_equal_only_for_one_format_architecture_and_slice_kind() {
        let arm = macho(b"thin arm", "arm64", &[]);
        assert_eq!(
            arm.slice_key(),
            macho(b"other bytes", "arm64", &[]).slice_key()
        );
        assert_ne!(
            arm.slice_key(),
            macho(b"thin x86", "x86_64", &[]).slice_key()
        );
        assert_ne!(
            arm.slice_key(),
            macho(b"fat", "arm64", &["x86_64"]).slice_key()
        );
        let mut elf = ArtifactIr::empty(ArtifactFormat::Elf, b"thin arm");
        elf.architecture = Some("arm64".to_owned());
        assert_ne!(arm.slice_key(), elf.slice_key());
    }

    #[test]
    fn slice_identity_tells_apart_two_slices_of_one_container_only() {
        let thin = macho(b"thin", "arm64", &[]);
        assert_eq!(thin.slice_fingerprint(), thin.fingerprint);
        let arm = macho(b"fat", "arm64", &["x86_64"]);
        let x86 = macho(b"fat", "x86_64", &["arm64"]);
        assert_eq!(arm.fingerprint, x86.fingerprint);
        assert_ne!(arm.slice_fingerprint(), x86.slice_fingerprint());
        assert_ne!(arm.slice_fingerprint(), arm.fingerprint);
        assert_eq!(
            arm.slice_fingerprint(),
            macho(b"fat", "arm64", &["x86_64"]).slice_fingerprint()
        );
    }

    #[test]
    fn serde_uses_the_same_format_labels_as_every_other_surface() {
        for format in [
            ArtifactFormat::Wasm,
            ArtifactFormat::Elf,
            ArtifactFormat::MachO,
            ArtifactFormat::PeCoff,
            ArtifactFormat::Archive,
        ] {
            let encoded = serde_json::to_string(&format).expect("format serializes");
            assert_eq!(encoded, format!("\"{}\"", format.name()));
            let decoded: ArtifactFormat = serde_json::from_str(&encoded).expect("format reads");
            assert_eq!(decoded, format);
        }
        assert!(serde_json::from_str::<ArtifactFormat>("\"mach-o\"").is_err());
    }

    #[test]
    fn artifact_payloads_are_base64_in_json_and_round_trip() {
        let bytes = vec![0, 1, 2, 250, 255];
        let mut artifact = ArtifactIr::empty(ArtifactFormat::Wasm, b"input");
        artifact.data_segments.push(ArtifactDataSegment {
            fingerprint: ArtifactFingerprint::from_content("data", &bytes),
            section: Some(1),
            offset: 0,
            bytes: bytes.clone(),
        });
        let json = serde_json::to_string(&artifact).expect("artifact serializes");
        assert!(json.contains("\"AAEC+v8=\""), "{json}");
        assert_eq!(
            serde_json::from_str::<ArtifactIr>(&json).expect("artifact reads"),
            artifact
        );
    }
}
