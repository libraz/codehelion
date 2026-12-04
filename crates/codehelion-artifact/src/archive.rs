//! Static archive implementation of the codehelion artifact backend boundary.
//!
//! An archive is not treated as one executable byte stream. Each local object
//! member is parsed by its format backend, then flattened only for common
//! metrics while retaining member provenance in [`ArtifactIr::archive_members`].

use std::collections::{BTreeMap, BTreeSet};

use crate::elf::ElfBackend;
use crate::identity::{PositionalCall, assign_identities};
use crate::macho::MachOBackend;
use crate::pe::PeCoffBackend;
use crate::support::format_support;
use crate::wasm::WasmBackend;
use crate::{
    ArtifactArchiveMember, ArtifactBackend, ArtifactCapabilities, ArtifactError,
    ArtifactFingerprint, ArtifactFormat, ArtifactIr, ArtifactSourceMapping, UnresolvedCall,
    detect_format,
};
use object::read::archive::ArchiveFile;

/// Parser backend for static archives containing locally embedded object files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ArchiveBackend;

/// First position a member header can occupy, past the archive magic.
///
/// Both flavours this backend claims start with an eight-byte magic. Special
/// members the reader consumes on its own never become member facts of this
/// IR, so an unreadable member found before any member was read is reported
/// from here rather than from a position this backend never observed.
const MEMBER_REGION_START: u64 = 8;

impl ArtifactBackend for ArchiveBackend {
    fn format(&self) -> ArtifactFormat {
        ArtifactFormat::Archive
    }

    fn detects(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n")
    }

    fn parse(&self, bytes: &[u8]) -> Result<ArtifactIr, ArtifactError> {
        self.parse_within(bytes, crate::dwarf::DwarfBudget::within(u64::MAX))
    }

    fn capabilities(&self) -> ArtifactCapabilities {
        format_support(ArtifactFormat::Archive).capabilities
    }
}

impl ArchiveBackend {
    /// The same parse, under bounds an operator narrowed.
    ///
    /// The bounds travel to the members: an archive is read by reading what it
    /// holds, so a ceiling that stopped at the container would leave the parse
    /// it delegates to unbounded. The members share one budget, so what one
    /// spends is gone for the next.
    ///
    /// # Errors
    ///
    /// The same as [`ArtifactBackend::parse`].
    pub fn parse_within(
        &self,
        bytes: &[u8],
        mut budget: crate::dwarf::DwarfBudget,
    ) -> Result<ArtifactIr, ArtifactError> {
        // The reader below also accepts archive flavours this backend does not
        // claim. Without this guard a caller trying backends in turn would see
        // input of another format reported as a broken archive, and would stop
        // instead of offering it to the backend that owns it.
        if !self.detects(bytes) {
            return Err(ArtifactError::WrongFormat {
                expected: ArtifactFormat::Archive,
            });
        }
        let archive = ArchiveFile::parse(bytes).map_err(|error| malformed(error.to_string()))?;
        let mut ir = ArtifactIr::empty(ArtifactFormat::Archive, bytes);
        let observed_bytes = ir.observed_bytes;
        // Where the next member header begins, advanced only by members the
        // container demonstrably holds. A member header that does not parse
        // has no position of its own, so this is the last position about this
        // archive that was actually observed.
        let mut next_header = MEMBER_REGION_START;
        let mut pending = PendingGraph::default();
        let mut names = NameBudget::within(observed_bytes);
        let mut architecture = MemberArchitecture::Unseen;
        for member in archive.members() {
            let member = match member {
                Ok(member) => member,
                Err(error) => {
                    // The unreadable bytes run from the last observed position
                    // to the end of the input. Recording that span keeps the
                    // record measured, where a member at the end of the
                    // archive would name a position no member occupies and a
                    // zero length that was never anyone's size.
                    ir.archive_members.push(incomplete_member(
                        "<truncated archive member>".to_owned(),
                        next_header,
                        observed_bytes.saturating_sub(next_header),
                        &error.to_string(),
                    ));
                    break;
                }
            };
            let full_name = String::from_utf8_lossy(member.name());
            let name = names.retain_member_name(&full_name);
            let (offset, size) = member.file_range();
            let thin = member.is_thin();
            if !thin {
                // Member data is padded to an even boundary, so a member whose
                // range the input holds in full establishes where the header
                // after it begins. A declared range running past the end
                // establishes nothing, and thin members hold no local bytes.
                let end = offset.saturating_add(size);
                if end <= observed_bytes {
                    next_header = end.saturating_add(end % 2).min(observed_bytes);
                }
            }
            let data = match member.data(bytes) {
                Ok(data) => data,
                Err(error) => {
                    ir.archive_members.push(incomplete_member(
                        name,
                        offset,
                        size,
                        &error.to_string(),
                    ));
                    continue;
                }
            };
            let fingerprint = if thin {
                // Thin members deliberately have no local payload. Their
                // declared member paths are still distinct local evidence,
                // unlike hashing the same empty byte slice for every member.
                ArtifactFingerprint::from_content("thin-archive-member", full_name.as_bytes())
            } else {
                ArtifactFingerprint::from_content("archive-member", data)
            };
            let format = detect_format(data);
            let mut provenance = ArtifactArchiveMember {
                name,
                fingerprint,
                // A thin member holds no local bytes, so the archive gives it
                // no position and no length; what the header declares is about
                // a file elsewhere, which this parse never read.
                offset: (!thin).then_some(offset),
                size: (!thin).then_some(size),
                format,
                thin,
                parse_error: None,
            };
            if thin {
                provenance.parse_error = Some(
                    "thin archive member has no local bytes; external paths are never followed"
                        .to_owned(),
                );
            } else if let Some(format) = format {
                match parse_member(format, data, &mut budget) {
                    Ok(member_ir) => {
                        architecture.observe(member_ir.architecture.as_deref());
                        merge_member(
                            &mut ir,
                            member_ir,
                            &provenance,
                            offset,
                            &mut pending,
                            &mut names,
                        );
                    }
                    Err(error) => provenance.parse_error = Some(error.to_string()),
                }
            } else {
                provenance.parse_error = Some("member format is not supported".to_owned());
            }
            ir.archive_members.push(provenance);
        }
        pending.finish(&mut ir);
        ir.architecture = architecture.common();
        ir.capabilities = ArtifactCapabilities {
            symbols: !ir.symbols.is_empty(),
            call_graph: !ir.calls.is_empty(),
            source_mapping: !ir.source_mappings.is_empty(),
            debug_info_unreadable: ir.capabilities.debug_info_unreadable,
            // A normalizer belongs to an instruction architecture, so this is
            // the union the members' own backends declared. Counting decoded
            // symbols instead would let one member whose text failed to decode
            // withdraw the normalized figures of every other member, which the
            // same objects report when they are analysed outside the archive.
            normalized_duplicates: ir.capabilities.normalized_duplicates,
            independent_data_segments: false,
            relocations: !ir.relocations.is_empty(),
            data_segments: !ir.data_segments.is_empty(),
        };
        Ok(ir)
    }
}

/// Bytes of member and section names one archive parse may retain.
///
/// A long-name table entry can be referenced by any number of member headers,
/// and every section of a member carries its member's name, so what is copied
/// grows with the member and section counts rather than with the input. The
/// allowance is a multiple of the input length; a name that does not fit is
/// elided, and the member or section is still listed.
struct NameBudget {
    remaining: usize,
}

/// Stands in for a member name the budget could not retain.
const ELIDED_MEMBER_NAME: &str = "<name elided>";

/// Retained name bytes allowed per byte of archive input.
const NAME_BYTES_PER_INPUT_BYTE: usize = 4;

impl NameBudget {
    fn within(input_bytes: u64) -> Self {
        Self {
            remaining: usize::try_from(input_bytes)
                .unwrap_or(usize::MAX)
                .saturating_mul(NAME_BYTES_PER_INPUT_BYTE),
        }
    }

    /// Take `bytes` if that many remain.
    const fn take(&mut self, bytes: usize) -> bool {
        if bytes > self.remaining {
            return false;
        }
        self.remaining -= bytes;
        true
    }

    fn retain_member_name(&mut self, name: &str) -> String {
        if self.take(name.len()) {
            name.to_owned()
        } else {
            ELIDED_MEMBER_NAME.to_owned()
        }
    }

    /// A section name qualified by its member, or `None` once none fits.
    fn retain_section_name(&mut self, member: &str, section: Option<&str>) -> Option<String> {
        let section = section.unwrap_or_default();
        let length = member.len().saturating_add(1).saturating_add(section.len());
        self.take(length).then(|| format!("{member}:{section}"))
    }
}

/// The architecture the parsed members agree on, if they all name the same one.
enum MemberArchitecture {
    /// No member has been parsed yet.
    Unseen,
    /// Every parsed member named this architecture.
    Common(String),
    /// Two parsed members disagreed, or one could not name its architecture.
    Mixed,
}

impl MemberArchitecture {
    fn observe(&mut self, member: Option<&str>) {
        *self = match (std::mem::replace(self, Self::Mixed), member) {
            (Self::Unseen, Some(member)) => Self::Common(member.to_owned()),
            (Self::Common(common), Some(member)) if common == member => Self::Common(common),
            _ => Self::Mixed,
        };
    }

    fn common(self) -> Option<String> {
        match self {
            Self::Common(common) => Some(common),
            Self::Unseen | Self::Mixed => None,
        }
    }
}

/// Record an unreadable archive member without discarding earlier members.
///
/// `offset` and `size` must be positions the parser observed: either the
/// member's declared range or the span from the last observed position to the
/// end of the input. Nothing about an unreadable member is inferred into them.
fn incomplete_member(name: String, offset: u64, size: u64, error: &str) -> ArtifactArchiveMember {
    let identity = format!("{name}:{offset}:{size}");
    ArtifactArchiveMember {
        name,
        fingerprint: ArtifactFingerprint::from_content(
            "archive-incomplete-member",
            identity.as_bytes(),
        ),
        offset: Some(offset),
        size: Some(size),
        format: None,
        thin: false,
        parse_error: Some(format!("truncated or unreadable archive member: {error}")),
    }
}

/// Read one member with the backend its magic names, under the same bounds
/// the archive was read under.
fn parse_member(
    format: ArtifactFormat,
    bytes: &[u8],
    budget: &mut crate::dwarf::DwarfBudget,
) -> Result<ArtifactIr, ArtifactError> {
    match format {
        ArtifactFormat::Wasm => WasmBackend.parse(bytes),
        ArtifactFormat::Elf => ElfBackend.parse_charged(bytes, None, budget),
        ArtifactFormat::MachO => MachOBackend.parse_charged(bytes, None, None, budget),
        ArtifactFormat::PeCoff => PeCoffBackend.parse(bytes),
        ArtifactFormat::Archive => Err(ArtifactError::Unsupported {
            format: ArtifactFormat::Archive,
        }),
    }
}

/// Merge a parsed local object without letting its local offsets act as IDs.
/// Fold one member's parsed IR into the archive's, moving every local offset
/// to where the member sits.
///
/// `base` is that position, taken as a value rather than read off the
/// provenance: only a member the archive carries bytes for is merged, and
/// asking a thin member where it sits is a question with no answer.
fn merge_member(
    archive: &mut ArtifactIr,
    member: ArtifactIr,
    provenance: &ArtifactArchiveMember,
    base: u64,
    pending: &mut PendingGraph,
    names: &mut NameBudget,
) {
    archive.capabilities.debug_info_unreadable |= member.capabilities.debug_info_unreadable;
    archive.capabilities.normalized_duplicates |= member.capabilities.normalized_duplicates;
    archive
        .sections
        .extend(member.sections.into_iter().map(|mut section| {
            section.name = names.retain_section_name(&provenance.name, section.name.as_deref());
            section.offset = base.saturating_add(section.offset);
            section
        }));
    archive.imports.extend(member.imports);
    // A member's own fingerprints are unique, so each names one merged position.
    let mut positions = BTreeMap::new();
    let wrap = |child| archive_member_fingerprint("archive-symbol", provenance.fingerprint, child);
    for mut symbol in member.symbols {
        positions.insert(symbol.fingerprint, archive.symbols.len());
        let content = symbol.content_identity();
        symbol.fingerprint = wrap(symbol.fingerprint);
        symbol.content_fingerprint = Some(content);
        symbol.section = None;
        symbol.offset = base.saturating_add(symbol.offset);
        archive.symbols.push(symbol);
    }
    let positioned = |values: Vec<ArtifactFingerprint>| {
        values
            .into_iter()
            .filter_map(|value| positions.get(&value).copied())
            .collect::<Vec<_>>()
    };
    pending.entry_points.extend(positioned(member.entry_points));
    pending
        .indirect_references
        .extend(positioned(member.indirect_references));
    pending
        .calls
        .extend(member.calls.into_iter().filter_map(|call| {
            let caller = positions.get(&call.caller).copied()?;
            let target = call.target.map(|target| positions.get(&target).copied());
            // A target the member established but this merge could not
            // re-map is a lost edge. Recording why keeps it unresolved
            // evidence instead of a call that looks like it had no target.
            let unresolved = match target {
                Some(None) => Some(UnresolvedCall::MissingRelocation),
                _ => call.unresolved,
            };
            Some(PositionalCall {
                caller,
                target: target.flatten(),
                unresolved,
            })
        }));
    archive
        .relocations
        .extend(member.relocations.into_iter().map(|mut relocation| {
            relocation.section = None;
            relocation.offset = base.saturating_add(relocation.offset);
            relocation
        }));
    pending.source_mappings.extend(
        member
            .source_mappings
            .into_iter()
            .map(|mapping| mapping.uri),
    );
    archive
        .data_segments
        .extend(member.data_segments.into_iter().map(|mut data| {
            data.fingerprint = archive_member_fingerprint(
                "archive-data",
                provenance.fingerprint,
                data.fingerprint,
            );
            data.section = None;
            data.offset = base.saturating_add(data.offset);
            data
        }));
}

/// Calls and roots of the merged members, by position in the archive's
/// symbol list, held until every member's symbols are in place.
#[derive(Default)]
struct PendingGraph {
    entry_points: Vec<usize>,
    indirect_references: Vec<usize>,
    calls: Vec<PositionalCall>,
    /// Source-map references of every member, ordered and deduplicated.
    source_mappings: BTreeSet<String>,
}

impl PendingGraph {
    /// Give every merged symbol its own fingerprint, then record calls and
    /// roots by it. Byte-identical members collide on every symbol here.
    fn finish(self, archive: &mut ArtifactIr) {
        archive.source_mappings = self
            .source_mappings
            .into_iter()
            .map(|uri| ArtifactSourceMapping { uri })
            .collect();
        let roots: BTreeSet<usize> = self
            .entry_points
            .iter()
            .chain(&self.indirect_references)
            .copied()
            .collect();
        archive.calls = assign_identities(&mut archive.symbols, &roots, self.calls);
        let symbols = &archive.symbols;
        let fingerprints = |positions: Vec<usize>| {
            let mut values: Vec<_> = positions
                .into_iter()
                .map(|position| symbols[position].fingerprint)
                .collect();
            values.sort();
            values.dedup();
            values
        };
        archive.entry_points = fingerprints(self.entry_points);
        archive.indirect_references = fingerprints(self.indirect_references);
    }
}

fn archive_member_fingerprint(
    domain: &str,
    member: ArtifactFingerprint,
    child: ArtifactFingerprint,
) -> ArtifactFingerprint {
    let mut bytes = Vec::with_capacity(32);
    bytes.extend(member.as_bytes());
    bytes.extend(child.as_bytes());
    ArtifactFingerprint::from_content(domain, &bytes)
}

const fn malformed(message: String) -> ArtifactError {
    ArtifactError::Malformed {
        format: ArtifactFormat::Archive,
        message,
    }
}

/// This build's reader for the format, the input it parses, and the magic that
/// makes arbitrary bytes look like one of its own.
#[cfg(test)]
pub(crate) fn under_test() -> crate::FormatUnderTest {
    crate::FormatUnderTest {
        backend: &ArchiveBackend,
        valid: tests::archive_fixture(),
        magics: &[b"!<arch>\n", b"!<thin>\n"],
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use object::write::{Object as WriteObject, StandardSection, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};

    fn coff_member(name: &[u8]) -> Vec<u8> {
        coff_member_with_code(name, &[0x90, 0xc3])
    }

    fn coff_member_with_code(name: &[u8], code: &[u8]) -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        let offset = object.append_section_data(text, code, 1);
        object.add_symbol(Symbol {
            name: name.to_vec(),
            value: offset,
            size: code.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        object.write().expect("write COFF member")
    }

    fn archive_member(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut member = Vec::new();
        let name = format!("{name}/");
        member.extend(format!("{name:<16}").as_bytes());
        member.extend(b"0           0     0     100644  ");
        member.extend(format!("{:<10}", bytes.len()).as_bytes());
        member.extend(b"`\n");
        member.extend(bytes);
        if !bytes.len().is_multiple_of(2) {
            member.push(b'\n');
        }
        member
    }

    pub(super) fn archive_fixture() -> Vec<u8> {
        let first = coff_member(b"left");
        let second = coff_member(b"right");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("left.obj", &first));
        archive.extend(archive_member("right.obj", &second));
        archive
    }

    /// An archive whose trailing member header stops mid-write, which is what
    /// an interrupted build or a partial download leaves behind. The returned
    /// position is where that header begins.
    fn archive_cut_inside_a_member_header() -> (Vec<u8>, u64) {
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("left.obj", &coff_member(b"left")));
        let header_start = archive.len() as u64;
        let second = archive_member("right.obj", &coff_member(b"right"));
        // Part of a member header is not a member header.
        archive.extend(&second[..20]);
        (archive, header_start)
    }

    fn thin_archive_fixture() -> Vec<u8> {
        let mut archive = b"!<thin>\n".to_vec();
        archive.extend(archive_member("left.obj", b""));
        archive.extend(archive_member("right.obj", b""));
        archive
    }

    #[test]
    fn delegates_local_coff_members_without_executing_them() {
        let ir = ArchiveBackend
            .parse(&archive_fixture())
            .expect("parse archive fixture");
        assert_eq!(ir.format, ArtifactFormat::Archive);
        assert_eq!(ir.archive_members.len(), 2, "{ir:#?}");
        assert!(
            ir.archive_members
                .iter()
                .all(|member| member.parse_error.is_none())
        );
        assert_eq!(ir.symbols.len(), 2, "{ir:#?}");
        assert_ne!(ir.symbols[0].fingerprint, ir.symbols[1].fingerprint);
        assert!(ir.capabilities.symbols);
    }

    #[test]
    fn the_architecture_is_recorded_only_when_every_parsed_member_shares_it() {
        let ir = ArchiveBackend
            .parse(&archive_fixture())
            .expect("parse archive fixture");
        assert_eq!(ir.architecture.as_deref(), Some("x86_64"));

        let mut object =
            WriteObject::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        object.append_section_data(text, &[0; 4], 4);
        let arm = object.write().expect("write AArch64 ELF member");
        let mut mixed = b"!<arch>\n".to_vec();
        mixed.extend(archive_member("arm.o", &arm));
        mixed.extend(archive_member("x86.obj", &coff_member(b"x86")));
        let ir = ArchiveBackend.parse(&mixed).expect("parse mixed archive");
        assert!(
            ir.archive_members
                .iter()
                .all(|member| member.parse_error.is_none()),
            "{ir:#?}"
        );
        assert_eq!(ir.architecture, None);
    }

    #[test]
    fn a_truncated_later_member_keeps_the_earlier_members_available() {
        let mut bytes = archive_fixture();
        bytes.truncate(bytes.len().saturating_sub(1));

        let ir = ArchiveBackend
            .parse(&bytes)
            .expect("a readable archive prefix remains useful");
        assert!(
            ir.archive_members
                .iter()
                .any(|member| member.name == "left.obj" && member.parse_error.is_none()),
            "the complete leading member remains available: {:#?}",
            ir.archive_members
        );
        assert!(
            ir.archive_members.iter().any(|member| {
                member
                    .parse_error
                    .as_deref()
                    .is_some_and(|error| error.contains("truncated or unreadable"))
            }),
            "the unreadable tail is accounted for: {:#?}",
            ir.archive_members
        );
    }

    /// An unreadable member has no position of its own, so the record for it
    /// carries the span the parser could not read: it starts where the parser
    /// stopped, never at the end of the archive, and its length is the extent
    /// of that span rather than a zero that reads as a measured size.
    #[test]
    fn an_unreadable_member_is_recorded_at_the_position_the_parser_reached() {
        let (bytes, header_start) = archive_cut_inside_a_member_header();

        let ir = ArchiveBackend
            .parse(&bytes)
            .expect("a readable archive prefix remains useful");
        assert!(
            ir.archive_members
                .iter()
                .any(|member| member.name == "left.obj" && member.parse_error.is_none()),
            "the complete leading member remains available: {:#?}",
            ir.archive_members
        );
        let incomplete = unreadable_member(&ir);
        assert_eq!(
            incomplete.offset,
            Some(header_start),
            "the record starts where the parser stopped: {:#?}",
            ir.archive_members
        );
        assert_ne!(
            incomplete.offset,
            Some(ir.observed_bytes),
            "no member begins at the end of the archive: {:#?}",
            ir.archive_members
        );
        assert_eq!(
            incomplete.size,
            Some(ir.observed_bytes - header_start),
            "the unread span is measured, not reported as empty: {:#?}",
            ir.archive_members
        );
    }

    /// Thin members hold no local bytes, so no member before the failure
    /// established a position. The span then reaches back to the first
    /// position a member header can occupy, which is still observed.
    #[test]
    fn an_unreadable_thin_member_spans_the_archive_from_its_member_region() {
        let mut bytes = b"!<thin>\n".to_vec();
        bytes.extend(archive_member("left.obj", b""));
        bytes.extend(&archive_member("right.obj", b"")[..20]);

        let ir = ArchiveBackend
            .parse(&bytes)
            .expect("a readable thin manifest prefix remains useful");
        let incomplete = unreadable_member(&ir);
        assert_eq!(incomplete.offset, Some(MEMBER_REGION_START), "{ir:#?}");
        assert_eq!(
            incomplete.size,
            Some(ir.observed_bytes - MEMBER_REGION_START),
            "{ir:#?}"
        );
    }

    fn unreadable_member(ir: &ArtifactIr) -> &ArtifactArchiveMember {
        ir.archive_members
            .iter()
            .find(|member| {
                member
                    .parse_error
                    .as_deref()
                    .is_some_and(|error| error.contains("truncated or unreadable"))
            })
            .expect("the unreadable bytes are accounted for")
    }

    #[test]
    fn thin_members_keep_distinct_path_based_fingerprints() {
        let ir = ArchiveBackend
            .parse(&thin_archive_fixture())
            .expect("parse thin archive manifest");
        assert_eq!(ir.archive_members.len(), 2, "{ir:#?}");
        assert!(ir.archive_members.iter().all(|member| member.thin));
        assert_ne!(
            ir.archive_members[0].fingerprint,
            ir.archive_members[1].fingerprint
        );
    }

    /// A normalizer belongs to an instruction architecture, so one member
    /// whose text does not decode cannot withdraw the normalized figures the
    /// other members support. The same objects report those figures when they
    /// are analysed outside the archive.
    #[test]
    fn an_undecodable_member_keeps_the_other_members_normalized_duplicates() {
        let mut archive = b"!<arch>\n".to_vec();
        // Two bodies that differ only in an immediate, which is exactly the
        // duplication normalization exists to see.
        archive.extend(archive_member(
            "left.obj",
            &coff_member_with_code(b"left", &[0xb8, 1, 0, 0, 0, 0xc3]),
        ));
        archive.extend(archive_member(
            "right.obj",
            &coff_member_with_code(b"right", &[0xb8, 2, 0, 0, 0, 0xc3]),
        ));
        // A lone escape byte is not a complete instruction.
        archive.extend(archive_member(
            "opaque.obj",
            &coff_member_with_code(b"opaque", &[0x0f]),
        ));

        let ir = ArchiveBackend.parse(&archive).expect("parse mixed archive");

        assert_eq!(ir.symbols.len(), 3, "{ir:#?}");
        assert!(
            ir.symbols.iter().any(|symbol| symbol.normalized.is_none()),
            "the fixture must contain a symbol that does not decode: {ir:#?}"
        );
        assert!(
            ir.capabilities.normalized_duplicates,
            "{:?}",
            ir.capabilities
        );
        let sizes = crate::metrics::classify_sizes(&ir);
        assert_eq!(sizes.duplicated_bytes, 0, "{sizes:#?}");
        assert_eq!(sizes.duplicated_bytes_normalized, Some(6), "{sizes:#?}");
        assert!(
            !sizes
                .assumptions
                .iter()
                .any(|assumption| assumption.contains("needs a normalizer for this architecture")),
            "{:?}",
            sizes.assumptions
        );
    }

    /// The same objects outside an archive establish the same capability, so
    /// being read inside one changes no architecture fact.
    #[test]
    fn membership_of_an_archive_does_not_change_a_normalizer_fact() {
        let member = coff_member_with_code(b"left", &[0xb8, 1, 0, 0, 0, 0xc3]);
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("left.obj", &member));

        let alone = PeCoffBackend
            .parse(&member)
            .expect("parse the object alone");
        let inside = ArchiveBackend.parse(&archive).expect("parse the archive");

        assert_eq!(
            inside.capabilities.normalized_duplicates,
            alone.capabilities.normalized_duplicates
        );
        assert!(inside.capabilities.normalized_duplicates);
    }

    /// A caller chaining backends learns "not mine", not "mine and broken".
    #[test]
    fn other_bytes_do_not_claim_the_backend() {
        let elf = {
            let mut object =
                WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
            let text = object.section_id(StandardSection::Text);
            object.append_section_data(text, &[0x90, 0xc3], 1);
            object.write().expect("write ELF object")
        };
        for other in [
            b"not an archive".as_slice(),
            elf.as_slice(),
            // An archive flavour with its own member layout, which this
            // backend does not read.
            b"<bigaf>\n".as_slice(),
            b"".as_slice(),
        ] {
            assert!(!ArchiveBackend.detects(other));
            assert!(
                matches!(
                    ArchiveBackend.parse(other),
                    Err(ArtifactError::WrongFormat {
                        expected: ArtifactFormat::Archive
                    })
                ),
                "{:02x?}",
                &other[..other.len().min(16)]
            );
        }
    }

    /// Everything the backend claims is answered by the archive reader itself.
    #[test]
    fn claimed_bytes_are_never_answered_with_another_format() {
        for claimed in [
            archive_fixture(),
            thin_archive_fixture(),
            b"!<arch>\n".to_vec(),
            b"!<thin>\njunk".to_vec(),
        ] {
            assert!(ArchiveBackend.detects(&claimed));
            assert!(
                !matches!(
                    ArchiveBackend.parse(&claimed),
                    Err(ArtifactError::WrongFormat { .. } | ArtifactError::Unsupported { .. })
                ),
                "{:02x?}",
                &claimed[..claimed.len().min(16)]
            );
        }
    }

    fn copies(ir: &ArtifactIr) -> usize {
        ir.symbols
            .iter()
            .filter(|symbol| symbol.content_fingerprint.is_some())
            .count()
    }

    fn assert_unique_fingerprints(ir: &ArtifactIr) {
        let distinct: BTreeSet<_> = ir.symbols.iter().map(|symbol| symbol.fingerprint).collect();
        assert_eq!(distinct.len(), ir.symbols.len(), "{ir:#?}");
    }

    /// Two `[] -> []` functions: a start function calling a second one that
    /// an element segment places in a table.
    fn wasm_member_with_calls_and_roots() -> Vec<u8> {
        let mut bytes = vec![0, b'a', b's', b'm', 1, 0, 0, 0];
        for (id, payload) in [
            (1_u8, &[1_u8, 0x60, 0, 0][..]),
            (3, &[2, 0, 0]),
            (4, &[1, 0x70, 0, 1]),
            (8, &[0]),
            (9, &[1, 0, 0x41, 0, 0x0b, 1, 1]),
            (10, &[2, 4, 0, 0x10, 1, 0x0b, 3, 0, 0x01, 0x0b]),
        ] {
            bytes.push(id);
            bytes.push(u8::try_from(payload.len()).unwrap());
            bytes.extend(payload);
        }
        bytes
    }

    /// One ELF object holding two local functions of one name and body.
    fn elf_member_with_copies() -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        for scope in [
            SymbolScope::Linkage,
            SymbolScope::Compilation,
            SymbolScope::Compilation,
        ] {
            let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
            let name: &[u8] = if scope == SymbolScope::Linkage {
                b"entry"
            } else {
                b"copy"
            };
            object.add_symbol(Symbol {
                name: name.to_vec(),
                value: offset,
                size: 2,
                kind: SymbolKind::Text,
                scope,
                weak: false,
                section: SymbolSection::Section(text),
                flags: SymbolFlags::None,
            });
        }
        object.write().expect("write ELF member")
    }

    /// One ELF object with a stable function beside a function whose body can
    /// change without changing the stable function's content identity.
    fn elf_member_with_keep_and_changed(changed_code: &[u8]) -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        let keep_offset = object.append_section_data(text, &[0x90, 0xc3], 1);
        object.add_symbol(Symbol {
            name: b"keep".to_vec(),
            value: keep_offset,
            size: 2,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let changed_offset = object.append_section_data(text, changed_code, 1);
        object.add_symbol(Symbol {
            name: b"changed".to_vec(),
            value: changed_offset,
            size: u64::try_from(changed_code.len()).expect("fixture code length fits"),
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        object.write().expect("write ELF member")
    }

    fn named_symbol<'a>(ir: &'a ArtifactIr, name: &str) -> &'a crate::ArtifactSymbol {
        ir.symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name))
            .expect("named symbol")
    }

    #[test]
    fn archive_content_identity_ignores_a_sibling_body_change() {
        let before_member = elf_member_with_keep_and_changed(&[0x90, 0xc3]);
        let after_member = elf_member_with_keep_and_changed(&[0x91, 0xc3]);
        let parse = |member: &[u8]| {
            let mut archive = b"!<arch>\n".to_vec();
            archive.extend(archive_member("module.o", member));
            ArchiveBackend.parse(&archive).expect("parse archive")
        };
        let before = parse(&before_member);
        let after = parse(&after_member);
        let before_keep = named_symbol(&before, "keep");
        let after_keep = named_symbol(&after, "keep");
        let before_changed = named_symbol(&before, "changed");
        let after_changed = named_symbol(&after, "changed");
        assert_eq!(before_keep.name, after_keep.name);
        assert_eq!(before_keep.code, after_keep.code);
        assert_eq!(
            before_keep.content_identity(),
            after_keep.content_identity()
        );
        assert_ne!(
            before_changed.content_identity(),
            after_changed.content_identity()
        );
    }

    #[test]
    fn macho_ownership_is_preserved_inside_a_mixed_archive() {
        use crate::ownership::{OwnDeclaration, Ownership, PlatformUnderscoreLookup, owner_of};

        let mut object = WriteObject::new(
            BinaryFormat::MachO,
            Architecture::X86_64,
            Endianness::Little,
        );
        let text = object.section_id(StandardSection::Text);
        let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
        object.add_symbol(Symbol {
            name: b"strtof".to_vec(),
            value: offset,
            size: 2,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let member = object.write().expect("write Mach-O member");
        let alone = MachOBackend.parse(&member).expect("parse Mach-O member");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("native.o", &member));
        archive.extend(archive_member("other.obj", &coff_member(b"_strtof")));
        let inside = ArchiveBackend.parse(&archive).expect("parse mixed archive");
        let own = OwnDeclaration::default();
        let classify = |ir: &ArtifactIr, index: usize| {
            owner_of(
                ir.symbols[index].name.as_deref(),
                PlatformUnderscoreLookup::new(ir).for_offset(ir.symbols[index].offset),
                &own,
            )
        };
        assert_eq!(classify(&alone, 0).ownership, Ownership::Toolchain);
        assert_eq!(classify(&inside, 0), classify(&alone, 0));
        assert_eq!(classify(&inside, 1).ownership, Ownership::Other);
    }

    #[test]
    fn parsed_macho_reserved_namespace_keeps_standalone_and_archive_ownership() {
        use crate::ownership::{
            OwnDeclaration, Ownership, PlatformUnderscoreLookup, ToolchainFamily, owner_of,
        };

        let mut object = WriteObject::new(
            BinaryFormat::MachO,
            Architecture::X86_64,
            Endianness::Little,
        );
        let text = object.section_id(StandardSection::Text);
        let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
        object.add_symbol(Symbol {
            name: b"_ZN9__gnu_cxx27__verbose_terminate_handlerEv".to_vec(),
            value: offset,
            size: 2,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let member = object.write().expect("write Mach-O member");
        let alone = MachOBackend.parse(&member).expect("parse Mach-O member");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("native.o", &member));
        let inside = ArchiveBackend.parse(&archive).expect("parse archive");
        let own = OwnDeclaration::default();
        let classify = |ir: &ArtifactIr, lookup: &PlatformUnderscoreLookup| {
            owner_of(
                ir.symbols[0].name.as_deref(),
                lookup.for_offset(ir.symbols[0].offset),
                &own,
            )
        };
        let standalone = classify(&alone, &PlatformUnderscoreLookup::new(&alone));
        let archived = classify(&inside, &PlatformUnderscoreLookup::new(&inside));
        assert_eq!(standalone, archived);
        assert_eq!(standalone.key, "__gnu_cxx");
        assert_eq!(standalone.ownership, Ownership::Toolchain);
        assert_eq!(standalone.family, Some(ToolchainFamily::Reserved));
    }

    #[test]
    fn identical_members_get_unique_symbol_fingerprints() {
        let member = coff_member(b"same");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("left.obj", &member));
        archive.extend(archive_member("right.obj", &member));

        let ir = ArchiveBackend.parse(&archive).expect("parse archive");

        assert_eq!(ir.symbols.len(), 2, "{ir:#?}");
        assert!(copies(&ir) >= 2, "{ir:#?}");
        assert_eq!(
            ir.symbols[0].content_fingerprint,
            ir.symbols[1].content_fingerprint
        );
        assert_unique_fingerprints(&ir);
        assert!(
            ir.symbols.iter().all(|symbol| symbol.identity_by_order),
            "{ir:#?}"
        );
    }

    #[test]
    fn a_member_level_copy_keeps_its_content_in_the_archive_key_space() {
        let member = elf_member_with_copies();
        let alone = ElfBackend.parse(&member).expect("parse the object alone");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("copies.o", &member));

        let ir = ArchiveBackend.parse(&archive).expect("parse archive");

        assert!(copies(&alone) >= 2, "{alone:#?}");
        let member_fingerprint = ir.archive_members[0].fingerprint;
        assert_eq!(ir.symbols.len(), alone.symbols.len(), "{ir:#?}");
        for (merged, original) in ir.symbols.iter().zip(&alone.symbols) {
            let wrap =
                |child| archive_member_fingerprint("archive-symbol", member_fingerprint, child);
            assert_eq!(merged.fingerprint, wrap(original.fingerprint));
            assert_eq!(
                merged.content_fingerprint,
                Some(original.content_identity())
            );
            assert_eq!(merged.identity_by_order, original.identity_by_order);
        }
        assert_unique_fingerprints(&ir);
    }

    #[test]
    fn calls_and_roots_of_identical_members_land_on_merged_symbols() {
        let member = wasm_member_with_calls_and_roots();
        let alone = WasmBackend.parse(&member).expect("parse the module alone");
        assert_eq!(alone.calls.len(), 1, "{alone:#?}");
        assert_eq!(alone.entry_points.len(), 1, "{alone:#?}");
        assert_eq!(alone.indirect_references.len(), 1, "{alone:#?}");
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(archive_member("left.wasm", &member));
        archive.extend(archive_member("right.wasm", &member));

        let ir = ArchiveBackend.parse(&archive).expect("parse archive");

        assert_eq!(ir.symbols.len(), 4, "{ir:#?}");
        assert!(copies(&ir) >= 2, "{ir:#?}");
        assert_unique_fingerprints(&ir);
        let symbols: BTreeSet<_> = ir.symbols.iter().map(|symbol| symbol.fingerprint).collect();
        assert_eq!(ir.calls.len(), 2, "{ir:#?}");
        assert!(ir.calls.iter().all(|call| {
            symbols.contains(&call.caller)
                && call.target.is_some_and(|target| symbols.contains(&target))
                && call.unresolved.is_none()
        }));
        assert_eq!(ir.entry_points.len(), 2, "{ir:#?}");
        assert_eq!(ir.indirect_references.len(), 2, "{ir:#?}");
        assert!(
            ir.entry_points
                .iter()
                .chain(&ir.indirect_references)
                .all(|root| symbols.contains(root))
        );
        let dead = crate::metrics::CallGraph::from_ir(&ir)
            .dead_code_candidates()
            .expect("the start functions establish roots");
        assert!(
            !dead.assumptions.iter().any(|assumption| {
                assumption.contains("matches no symbol") || assumption.contains("share one")
            }),
            "{dead:#?}"
        );
    }

    /// Changed member bytes still travel member iteration and delegation.
    ///
    /// Generated input is only worth anything if it gets past the archive
    /// magic, so this pins the reachability the property test below relies on:
    /// the altered instruction comes back out of a delegated member parse.
    #[test]
    fn an_altered_member_is_read_through_member_iteration_and_delegation() {
        let mut bytes = archive_fixture();
        let position = bytes
            .windows(2)
            .position(|window| window == [0x90, 0xc3])
            .expect("fixture carries its member instruction bytes");
        bytes[position] = 0x50;

        let ir = ArchiveBackend
            .parse(&bytes)
            .expect("altered fixture parses");
        assert_eq!(ir.archive_members.len(), 2, "{ir:#?}");
        assert_eq!(ir.symbols.len(), 2, "{ir:#?}");
        assert!(
            ir.symbols.iter().any(|symbol| symbol.code == [0x50, 0xc3]),
            "{ir:#?}"
        );
        assert!(
            ir.symbols
                .iter()
                .all(|symbol| symbol.normalized.is_some() && !symbol.code.is_empty()),
            "{ir:#?}"
        );
    }

    /// A GNU member header whose name field is `name`, spelled as given.
    fn raw_header(name: &str, size: usize) -> Vec<u8> {
        let mut header = format!("{name:<16}").into_bytes();
        header.extend(b"0           0     0     100644  ");
        header.extend(format!("{size:<10}").as_bytes());
        header.extend(b"`\n");
        header
    }

    /// One long-name table entry referenced by every member header costs the
    /// archive the name once per member unless retained names are bounded.
    #[test]
    fn a_long_name_shared_by_many_members_is_not_retained_once_per_member() {
        let table = format!("{}/\n", "n".repeat(4096));
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(raw_header("//", table.len()));
        archive.extend(table.as_bytes());
        let module = b"\0asm\x01\0\0\0";
        for _ in 0..300 {
            archive.extend(raw_header("/0", module.len()));
            archive.extend(module);
        }

        let ir = ArchiveBackend.parse(&archive).expect("parse the archive");

        assert_eq!(ir.archive_members.len(), 300);
        let retained: usize = ir
            .archive_members
            .iter()
            .map(|member| member.name.len())
            .sum();
        assert!(
            retained <= NAME_BYTES_PER_INPUT_BYTE * archive.len(),
            "{retained} name bytes retained from {} input bytes",
            archive.len()
        );
    }

    #[test]
    fn a_name_budget_elides_what_does_not_fit_and_keeps_what_does() {
        let mut names = NameBudget { remaining: 12 };

        assert_eq!(names.retain_member_name("short.o"), "short.o");
        assert_eq!(names.retain_member_name("longer.o"), ELIDED_MEMBER_NAME);
        assert_eq!(
            names.retain_section_name("a", Some(".t")),
            Some("a:.t".to_owned())
        );
        assert_eq!(names.retain_section_name("member", Some(".text")), None);
    }

    /// Members each declaring a distinct source map merge into one sorted,
    /// deduplicated list, however many members carry it.
    #[test]
    fn member_source_mappings_merge_into_one_sorted_deduplicated_list() {
        let mut archive = b"!<arch>\n".to_vec();
        let mut expected = BTreeSet::new();
        for member in 0..3000_u32 {
            let uri = format!("m{:04}.map", (member * 7) % 2500);
            let mut module = b"\0asm\x01\0\0\0".to_vec();
            module.extend([0, u8::try_from(1 + 16 + uri.len()).expect("short"), 16]);
            module.extend(b"sourceMappingURL");
            module.extend(uri.as_bytes());
            archive.extend(archive_member(&format!("w{member}.o"), &module));
            expected.insert(uri);
        }

        let ir = ArchiveBackend.parse(&archive).expect("parse the archive");

        let uris: Vec<_> = ir
            .source_mappings
            .iter()
            .map(|mapping| mapping.uri.clone())
            .collect();
        assert_eq!(uris, expected.into_iter().collect::<Vec<_>>());
    }
}
