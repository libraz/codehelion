//! PE and COFF implementation of the codehelion artifact backend boundary.
//!
//! The backend reads bytes through the safe `object` API and never maps or
//! executes the inspected artifact. PDB source locations are intentionally a
//! separate correlation input: this parser establishes only facts present in
//! the PE or COFF container itself.

use std::collections::{BTreeSet, HashMap};
use std::io::Cursor;

use crate::dwarf::{DwarfBudget, DwarfPathInterner, source_path_prefix_within};
use crate::identity::assign_identities;
use crate::native::{
    collect_sections, collect_text_symbols, collect_undefined_imports, symbol_fingerprint,
};
use crate::support::format_support;
use crate::x86::X86_NORMALIZATION_VERSION;
use crate::{
    ArtifactBackend, ArtifactCapabilities, ArtifactError, ArtifactFingerprint, ArtifactFormat,
    ArtifactIr, ArtifactSymbol, is_pe_coff,
};
use object::Object;
use pdb::{FallibleIterator, PDB};

#[cfg(test)]
use crate::ArtifactImportKind;

/// Parser backend for PE images and COFF objects.
#[derive(Debug, Default, Clone, Copy)]
pub struct PeCoffBackend;

/// Version of the shared x86 instruction-shape normalization representation.
pub const PE_COFF_NORMALIZATION_VERSION: &str = X86_NORMALIZATION_VERSION;

impl ArtifactBackend for PeCoffBackend {
    fn format(&self) -> ArtifactFormat {
        ArtifactFormat::PeCoff
    }

    fn detects(&self, bytes: &[u8]) -> bool {
        // `object` verifies the complete container. This inexpensive check is
        // the same dispatch evidence `detect_format` uses, so the two agree.
        is_pe_coff(bytes)
    }

    fn parse(&self, bytes: &[u8]) -> Result<ArtifactIr, ArtifactError> {
        self.parse_with_pdb(bytes, None)
    }

    fn capabilities(&self) -> ArtifactCapabilities {
        format_support(ArtifactFormat::PeCoff).capabilities
    }
}

impl PeCoffBackend {
    /// Parse a PE or COFF artifact with an optional, already-read PDB.
    ///
    /// A PDB is used only for a PE image that carries matching `CodeView` GUID
    /// and age metadata. COFF objects have no corresponding image identity, so
    /// a supplied PDB is rejected rather than guessed at.
    ///
    /// # Errors
    ///
    /// Returns an error when the input is another format, malformed, or the
    /// optional PDB does not match the PE image exactly enough to be evidence.
    pub fn parse_with_pdb(
        &self,
        bytes: &[u8],
        pdb_bytes: Option<&[u8]>,
    ) -> Result<ArtifactIr, ArtifactError> {
        self.parse_within(bytes, pdb_bytes, DwarfBudget::within(u64::MAX))
    }

    /// The same parse, under bounds an operator narrowed.
    ///
    /// A PDB describes line rows far more compactly than the structures built
    /// from them, so `budget` bounds the rows read and the source locations
    /// attached, as it does for DWARF.
    ///
    /// # Errors
    ///
    /// The same as [`Self::parse_with_pdb`].
    pub fn parse_within(
        &self,
        bytes: &[u8],
        pdb_bytes: Option<&[u8]>,
        mut budget: DwarfBudget,
    ) -> Result<ArtifactIr, ArtifactError> {
        if !self.detects(bytes) {
            return Err(ArtifactError::WrongFormat {
                expected: ArtifactFormat::PeCoff,
            });
        }
        let file = object::File::parse(bytes).map_err(|error| malformed(error.to_string()))?;
        if !matches!(
            file.format(),
            object::BinaryFormat::Coff | object::BinaryFormat::Pe
        ) {
            return Err(ArtifactError::WrongFormat {
                expected: ArtifactFormat::PeCoff,
            });
        }
        let mut ir = ArtifactIr::empty(ArtifactFormat::PeCoff, bytes);
        ir.architecture = crate::architecture_label(file.architecture());
        collect_sections(&file, &mut ir).map_err(|error| malformed(error.to_string()))?;
        collect_undefined_imports(file.symbols(), &mut ir);
        let named = collect_symbols(&file, &mut ir)?;
        // An inferred region is offered to the PDB join like any other. A
        // linked image is the case where the debug information is all there is
        // to go on, so leaving the region out of the join would discard the
        // only evidence for exactly the input that needs it.
        let positions = if ir.symbols.is_empty() {
            infer_text_regions(&file, &mut ir)?
        } else {
            named
        };
        assign_identities(&mut ir.symbols, &BTreeSet::new(), Vec::new());
        let symbol_ranges = symbol_ranges(&positions, &ir.symbols);
        let debug_info_unreadable = match pdb_bytes {
            Some(pdb_bytes) => {
                collect_pdb_frames(&file, pdb_bytes, &symbol_ranges, &mut ir, &mut budget)?
            }
            None => false,
        };
        ir.capabilities = ArtifactCapabilities {
            symbols: !ir.symbols.is_empty(),
            call_graph: false,
            source_mapping: !ir.source_mappings.is_empty(),
            debug_info_unreadable,
            normalized_duplicates: crate::x86::supports_normalized_duplicates(file.architecture()),
            independent_data_segments: false,
            relocations: !ir.relocations.is_empty(),
            data_segments: !ir.data_segments.is_empty(),
        };
        Ok(ir)
    }
}

/// Put a PDB address into the same space the image's symbols are read in.
///
/// A PDB records a relative address, while the symbols and sections of a
/// linked image are read at the address they will be loaded at. Comparing the
/// two without saying which is which puts every line record below the first
/// symbol, so nothing joins and the debug information silently counts for
/// nothing. A relocatable object has no load address and this adds zero.
fn symbol_address_of(file: &object::File<'_>, relative_address: u32) -> u64 {
    use object::Object as _;

    file.relative_address_base()
        .saturating_add(u64::from(relative_address))
}

/// One parser-local symbol address range used to join PDB RVAs to stable IDs.
#[derive(Debug, Clone, Copy)]
struct SymbolRange {
    fingerprint: ArtifactFingerprint,
    start: u64,
    end: u64,
}

/// Join ranges keyed by the fingerprints `symbols` carry once identities are
/// assigned, from each record's position, address and size.
fn symbol_ranges(positions: &[(usize, u64, u64)], symbols: &[ArtifactSymbol]) -> Vec<SymbolRange> {
    positions
        .iter()
        .map(|(position, address, size)| SymbolRange {
            fingerprint: symbols[*position].fingerprint,
            start: *address,
            end: address.saturating_add(*size),
        })
        .collect()
}

/// Collect text symbols with each one's position, address and size.
fn collect_symbols(
    file: &object::File<'_>,
    ir: &mut ArtifactIr,
) -> Result<Vec<(usize, u64, u64)>, ArtifactError> {
    collect_text_symbols(file, ir)
        .map(|ranges| {
            ranges
                .into_iter()
                .map(|range| (range.position, range.address, range.size))
                .collect()
        })
        .map_err(|error| malformed(error.to_string()))
}

/// Preserve executable code in a PE/COFF image that has no COFF symbols.
///
/// Linked release images commonly omit the symbol table. One explicitly
/// inferred region per text section says that code was observed while making
/// clear that no function boundary was available.
fn infer_text_regions(
    file: &object::File<'_>,
    ir: &mut ArtifactIr,
) -> Result<Vec<(usize, u64, u64)>, ArtifactError> {
    crate::native::infer_text_regions(file, ir, |section, normalized, data| {
        symbol_fingerprint(None, section, normalized, data)
    })
    .map_err(|error| malformed(error.to_string()))
}

/// One PDB line row, held compactly until it is attached to a symbol.
#[derive(Debug, Clone, Copy)]
struct PdbRow {
    address: u64,
    source: u32,
    line: u32,
    column: Option<u32>,
}

/// Attach PDB line records to symbol identities after checking `CodeView` identity.
///
/// PDB RVAs and image symbol addresses are used only during this join. The
/// stored graph keeps stable symbol fingerprints and source locations, never a
/// PE address, section number, or PDB stream index as identity.
///
/// Returns whether the PDB could not be read in full: a row, module or file
/// entry failed to read, or `budget` stopped the collection or the attachment.
/// Once the PDB has opened and matched the image, a failure to read modules or
/// rows is reported this way and keeps what was read before it.
///
/// # Errors
///
/// The PDB cannot be opened, does not match the image, or its address map,
/// string table or debug information cannot be read.
#[allow(
    clippy::too_many_lines,
    reason = "the identity check, fallible PDB iteration, and stable-ID attachment form one safety boundary"
)]
fn collect_pdb_frames(
    file: &object::File<'_>,
    pdb_bytes: &[u8],
    symbol_ranges: &[SymbolRange],
    ir: &mut ArtifactIr,
    budget: &mut DwarfBudget,
) -> Result<bool, ArtifactError> {
    if file.format() != object::BinaryFormat::Pe {
        return Err(malformed(
            "a PDB can only describe a PE image, not a COFF object".to_owned(),
        ));
    }
    let image_pdb = file
        .pdb_info()
        .map_err(|error| malformed(error.to_string()))?
        .ok_or_else(|| malformed("PE image has no CodeView PDB identity".to_owned()))?;
    let mut pdb =
        PDB::open(Cursor::new(pdb_bytes)).map_err(|error| malformed(error.to_string()))?;
    let pdb_info = pdb
        .pdb_information()
        .map_err(|error| malformed(error.to_string()))?;
    if !pdb_identity_matches(
        pdb_info.guid.to_bytes_le(),
        pdb_info.age,
        image_pdb.guid(),
        image_pdb.age(),
    ) {
        return Err(malformed(
            "PDB GUID or age does not match the PE image".to_owned(),
        ));
    }
    let address_map = pdb
        .address_map()
        .map_err(|error| malformed(error.to_string()))?;
    let string_table = pdb
        .string_table()
        .map_err(|error| malformed(error.to_string()))?;
    let debug_information = pdb
        .debug_information()
        .map_err(|error| malformed(error.to_string()))?;
    let Ok(mut modules) = debug_information.modules() else {
        return Ok(true);
    };
    let mut rows = Vec::new();
    let mut paths = DwarfPathInterner::with_limit(budget.path_bytes);
    let mut unreadable = false;
    let line_limit = budget.line_records;
    let mut entries = budget.entries;
    'modules: loop {
        let module = match modules.next() {
            Ok(Some(module)) => module,
            Ok(None) => break,
            Err(_) => {
                unreadable = true;
                break;
            }
        };
        if entries == 0 {
            unreadable = true;
            break;
        }
        entries -= 1;
        let module_info = match pdb.module_info(&module) {
            Ok(Some(module_info)) => module_info,
            Ok(None) => continue,
            Err(_) => {
                unreadable = true;
                continue;
            }
        };
        let Ok(program) = module_info.line_program() else {
            unreadable = true;
            continue;
        };
        let mut lines = program.lines();
        loop {
            let line = match lines.next() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(_) => {
                    unreadable = true;
                    break;
                }
            };
            if entries == 0 {
                unreadable = true;
                break 'modules;
            }
            entries -= 1;
            let Some(rva) = line.offset.to_rva(&address_map) else {
                continue;
            };
            let Ok(file_info) = program.get_file_info(line.file_index) else {
                unreadable = true;
                continue;
            };
            let Ok(source) = file_info.name.to_string_lossy(&string_table) else {
                unreadable = true;
                continue;
            };
            let Some(source) = paths.intern(source.into_owned()) else {
                unreadable = true;
                if paths.exhausted() {
                    break 'modules;
                }
                continue;
            };
            if rows.len() >= line_limit {
                unreadable = true;
                break 'modules;
            }
            rows.push(PdbRow {
                address: symbol_address_of(file, rva.0),
                source,
                line: line.line_start,
                column: line.column_start.filter(|column| *column != 0),
            });
        }
    }
    budget.entries = entries;
    budget.line_records = line_limit.saturating_sub(rows.len());
    budget.path_bytes = budget.path_bytes.saturating_sub(paths.bytes());
    Ok(attach_pdb_rows(rows, &paths, symbol_ranges, budget, ir) || unreadable)
}

/// Give each symbol the source locations of the rows inside its address range.
///
/// What a symbol keeps is bounded per symbol, in total, and in source-path
/// bytes, ordered by location so the cut is a function of the input. Returns
/// whether a bound dropped any location.
fn attach_pdb_rows(
    mut rows: Vec<PdbRow>,
    paths: &DwarfPathInterner,
    symbol_ranges: &[SymbolRange],
    budget: &mut DwarfBudget,
    ir: &mut ArtifactIr,
) -> bool {
    rows.sort_by_key(|row| row.address);
    let symbol_rows: HashMap<_, _> = ir
        .symbols
        .iter()
        .enumerate()
        .map(|(index, symbol)| (symbol.fingerprint, index))
        .collect();
    let mut truncated = false;
    let mut remaining_frames = budget.inline_frames;
    let mut remaining_source_bytes = budget.inline_source_bytes;
    let mut source_paths = BTreeSet::new();
    for range in symbol_ranges {
        if remaining_frames == 0 {
            truncated = true;
            break;
        }
        let start = rows.partition_point(|row| row.address < range.start);
        let mut candidates: Vec<_> = rows[start..]
            .iter()
            .take_while(|row| row.address < range.end)
            .take(budget.symbol_candidates.saturating_add(1))
            .collect();
        if candidates.len() > budget.symbol_candidates {
            candidates.truncate(budget.symbol_candidates);
            truncated = true;
        }
        candidates.sort_by(|left, right| {
            (paths.get(left.source), left.line, left.column).cmp(&(
                paths.get(right.source),
                right.line,
                right.column,
            ))
        });
        candidates.dedup_by(|left, right| {
            (left.source, left.line, left.column) == (right.source, right.line, right.column)
        });
        let retained = candidates
            .len()
            .min(budget.symbol_inline_frames)
            .min(remaining_frames)
            .min(source_path_prefix_within(
                candidates.iter().map(|row| paths.get(row.source).len()),
                remaining_source_bytes,
            ));
        if retained < candidates.len() {
            candidates.truncate(retained);
            truncated = true;
        }
        remaining_frames -= candidates.len();
        remaining_source_bytes = remaining_source_bytes.saturating_sub(
            candidates
                .iter()
                .map(|row| paths.get(row.source).len())
                .sum(),
        );
        let Some(index) = symbol_rows.get(&range.fingerprint) else {
            continue;
        };
        if candidates.is_empty() {
            continue;
        }
        source_paths.extend(candidates.iter().map(|row| paths.get(row.source)));
        ir.symbols[*index].inline_stack = candidates
            .iter()
            .map(|row| crate::ArtifactInlineFrame {
                evidence_kind: crate::ArtifactSourceLocationEvidenceKind::Pdb,
                source: paths.get(row.source).to_owned(),
                line: Some(row.line),
                column: row.column,
            })
            .collect();
    }
    budget.inline_frames = remaining_frames;
    budget.inline_source_bytes = remaining_source_bytes;
    ir.source_mappings = source_paths
        .into_iter()
        .map(|uri| crate::ArtifactSourceMapping {
            uri: uri.to_owned(),
        })
        .collect();
    truncated
}

/// Determine whether a PDB identity can describe the PE image identity.
///
/// A linker can rewrite a PDB without relinking its PE image. Therefore the
/// matching GUID must be exact while the PDB age may be newer than the age
/// recorded in the PE image.
fn pdb_identity_matches(
    pdb_guid: [u8; 16],
    pdb_age: u32,
    image_guid: [u8; 16],
    image_age: u32,
) -> bool {
    pdb_guid == image_guid && pdb_age >= image_age
}

const fn malformed(message: String) -> ArtifactError {
    ArtifactError::Malformed {
        format: ArtifactFormat::PeCoff,
        message,
    }
}

/// This build's reader for the format, the input it parses, and the magic that
/// makes arbitrary bytes look like one of its own.
#[cfg(test)]
pub(crate) fn under_test() -> crate::FormatUnderTest {
    crate::FormatUnderTest {
        backend: &PeCoffBackend,
        valid: tests::coff_fixture(),
        magics: &[&[0x64, 0x86], b"MZ"],
    }
}

#[cfg(test)]
mod pdb_fixture;

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::pdb_fixture::{Module, pdb, pe_image};

    use super::*;
    use object::write::{Object as WriteObject, StandardSection, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};

    pub(super) fn coff_fixture() -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
        object.add_symbol(Symbol {
            name: b"render".to_vec(),
            value: offset,
            size: 2,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        object.write().expect("write COFF fixture")
    }

    fn coff_fixture_without_symbols() -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        object.append_section_data(text, &[0x90, 0xc3], 1);
        object.write().expect("write symbol-free COFF fixture")
    }

    fn coff_zero_sized_alias_fixture() -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
        for (name, size) in [(b"implementation".as_slice(), 2), (b"alias", 0)] {
            object.add_symbol(Symbol {
                name: name.to_vec(),
                value: offset,
                size,
                kind: SymbolKind::Text,
                scope: SymbolScope::Dynamic,
                weak: false,
                section: SymbolSection::Section(text),
                flags: SymbolFlags::None,
            });
        }
        object.write().expect("write zero-sized COFF alias fixture")
    }

    fn coff_undefined_import_fixture() -> Vec<u8> {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        object.add_symbol(Symbol {
            name: b"external_call".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        object.write().expect("write COFF undefined import fixture")
    }

    #[test]
    fn sorted_pdb_line_addresses_are_sliced_to_each_symbol_range() {
        let frames = [(2, "before"), (10, "start"), (12, "inside"), (15, "after")];
        let start = frames.partition_point(|(address, _)| *address < 10);
        let matched: Vec<_> = frames[start..]
            .iter()
            .take_while(|(address, _)| *address < 15)
            .map(|(_, label)| *label)
            .collect();

        assert_eq!(matched, ["start", "inside"]);
    }

    /// An image symbol covering `[0, 100)` and 40 rows of one source file, each
    /// on its own line and at its own address.
    fn rows_over_one_symbol(
        rows: usize,
    ) -> (ArtifactIr, Vec<SymbolRange>, Vec<PdbRow>, DwarfPathInterner) {
        let ir = PeCoffBackend
            .parse(&coff_fixture())
            .expect("parse COFF fixture");
        let ranges = vec![SymbolRange {
            fingerprint: ir.symbols[0].fingerprint,
            start: 0,
            end: 100,
        }];
        let mut paths = DwarfPathInterner::default();
        let source = paths.intern("C:\\src\\unit.c".to_owned()).unwrap();
        let rows = (0..rows)
            .map(|index| PdbRow {
                address: index as u64,
                source,
                line: u32::try_from(index).unwrap() + 1,
                column: None,
            })
            .collect();
        (ir, ranges, rows, paths)
    }

    #[test]
    fn pdb_rows_within_every_bound_are_attached_without_marking_the_debug_information_unreadable() {
        let (mut ir, ranges, rows, paths) = rows_over_one_symbol(40);

        let truncated =
            attach_pdb_rows(rows, &paths, &ranges, &mut DwarfBudget::default(), &mut ir);

        assert!(!truncated);
        assert_eq!(ir.symbols[0].inline_stack.len(), 40);
        assert_eq!(ir.source_mappings.len(), 1);
    }

    #[test]
    fn pdb_attachment_stops_at_each_bound_and_reports_it() {
        let bounds: [fn(&mut DwarfBudget); 4] = [
            |budget| budget.symbol_candidates = 5,
            |budget| budget.symbol_inline_frames = 5,
            |budget| budget.inline_frames = 5,
            |budget| budget.inline_source_bytes = "C:\\src\\unit.c".len() * 5,
        ];
        for narrow in bounds {
            let (mut ir, ranges, rows, paths) = rows_over_one_symbol(40);
            let mut budget = DwarfBudget::default();
            narrow(&mut budget);

            let truncated = attach_pdb_rows(rows, &paths, &ranges, &mut budget, &mut ir);

            assert!(truncated, "{budget:?}");
            assert!(
                (1..=5).contains(&ir.symbols[0].inline_stack.len()),
                "{budget:?} kept {}",
                ir.symbols[0].inline_stack.len()
            );
            assert_eq!(ir.source_mappings.len(), 1, "{budget:?}");
        }
    }

    #[test]
    fn a_pdb_is_bounded_by_the_budget_of_an_untrusted_read() {
        let (mut ir, ranges, rows, paths) = rows_over_one_symbol(40);

        let truncated = attach_pdb_rows(
            rows,
            &paths,
            &ranges,
            &mut DwarfBudget::default().bounded_by(8),
            &mut ir,
        );

        assert!(truncated);
        assert!(ir.symbols[0].inline_stack.len() <= 8);
    }

    #[test]
    fn parses_a_coff_function_without_executing_it() {
        let ir = PeCoffBackend
            .parse(&coff_fixture())
            .expect("parse COFF fixture");
        assert_eq!(ir.format, ArtifactFormat::PeCoff);
        assert_eq!(ir.architecture.as_deref(), Some("x86_64"));
        assert_eq!(ir.symbols.len(), 1, "{ir:#?}");
        assert!(ir.capabilities.symbols);
        assert_eq!(ir.symbols[0].name.as_deref(), Some("render"));
        assert_eq!(ir.symbols[0].code, vec![0x90, 0xc3]);
        assert_eq!(
            ir.symbols[0]
                .normalized
                .as_ref()
                .map(|value| value.version.as_str()),
            Some(PE_COFF_NORMALIZATION_VERSION)
        );
    }

    /// An inferred region is something the debug information can be joined to.
    ///
    /// A linked image usually has no symbol table, so this region is the only
    /// thing a PDB's line records have to attach to. Handing back its address
    /// range is what makes that possible; dropping it leaves the image read
    /// as code nobody can say anything about.
    #[test]
    fn an_inferred_text_region_can_be_joined_to_debug_information() {
        let bytes = coff_fixture_without_symbols();
        let file = object::File::parse(bytes.as_slice()).expect("parse symbol-free COFF fixture");
        let mut ir = ArtifactIr::empty(ArtifactFormat::PeCoff, &bytes);
        let positions = infer_text_regions(&file, &mut ir).expect("infer the text region");
        let ranges = symbol_ranges(&positions, &ir.symbols);

        assert_eq!(ranges.len(), ir.symbols.len());
        assert_eq!(ranges[0].fingerprint, ir.symbols[0].fingerprint);
        assert!(ranges[0].end > ranges[0].start);
    }

    /// A relocatable object is read where it sits, so nothing is added.
    #[test]
    fn a_relative_address_without_a_load_address_is_itself() {
        let bytes = coff_fixture();
        let file = object::File::parse(bytes.as_slice()).expect("parse COFF fixture");

        assert_eq!(symbol_address_of(&file, 0x20), 0x20);
    }

    #[test]
    fn symbol_free_coff_keeps_an_explicitly_inferred_text_region() {
        let ir = PeCoffBackend
            .parse(&coff_fixture_without_symbols())
            .expect("parse symbol-free COFF fixture");
        assert_eq!(ir.symbols.len(), 1, "{ir:#?}");
        assert!(ir.capabilities.symbols);
        assert!(ir.symbols[0].size_inferred);
        assert_eq!(ir.symbols[0].name, None);
        assert_eq!(ir.symbols[0].code, vec![0x90, 0xc3]);
    }

    #[test]
    fn zero_sized_coff_alias_is_retained_without_claiming_implementation_bytes() {
        let ir = PeCoffBackend
            .parse(&coff_zero_sized_alias_fixture())
            .expect("parse zero-sized COFF alias fixture");
        let alias = ir
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some("alias"))
            .expect("alias record");
        let implementation = ir
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some("implementation"))
            .expect("implementation record");
        assert!(alias.size_inferred);
        assert_eq!(alias.size, 0);
        assert!(alias.code.is_empty(), "code: {:?}", alias.code);
        assert_eq!(implementation.code, vec![0x90, 0xc3]);
    }

    #[test]
    fn records_undefined_coff_symbols_as_imports() {
        let ir = PeCoffBackend
            .parse(&coff_undefined_import_fixture())
            .expect("parse COFF undefined import fixture");
        assert_eq!(ir.imports.len(), 1, "{ir:#?}");
        assert_eq!(ir.imports[0].name.as_deref(), Some("external_call"));
        assert_eq!(ir.imports[0].kind, ArtifactImportKind::Function);
    }

    #[test]
    fn pe_copies_get_unique_fingerprints() {
        let mut object =
            WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        for _ in 0..2 {
            let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
            object.add_symbol(Symbol {
                name: b"copy".to_vec(),
                value: offset,
                size: 2,
                kind: SymbolKind::Text,
                scope: SymbolScope::Compilation,
                weak: false,
                section: SymbolSection::Section(text),
                flags: SymbolFlags::None,
            });
        }
        let bytes = object.write().expect("write COFF copies fixture");

        let ir = PeCoffBackend
            .parse(&bytes)
            .expect("parse COFF copies fixture");

        assert_eq!(ir.symbols.len(), 2, "{ir:#?}");
        assert!(
            ir.symbols
                .iter()
                .all(|symbol| symbol.content_fingerprint.is_some()),
            "{ir:#?}"
        );
        assert_ne!(ir.symbols[0].fingerprint, ir.symbols[1].fingerprint);
    }

    /// A DOS header without a PE signature is another format, not a broken PE.
    #[test]
    fn a_dos_header_without_a_pe_signature_is_another_format() {
        let mut pe = [0_u8; 68];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        let mut signed = pe;
        signed[64..68].copy_from_slice(b"PE\0\0");
        let inputs: [&[u8]; 6] = [b"MZ", b"MZ\x90\0", &pe, &signed, &[0x64, 0x86], b"plain"];
        for input in inputs {
            assert_eq!(
                PeCoffBackend.detects(input),
                crate::detect_format(input) == Some(ArtifactFormat::PeCoff),
                "{input:02x?}"
            );
        }
        for dos in [b"MZ".as_slice(), pe.as_slice()] {
            assert!(matches!(
                PeCoffBackend.parse(dos),
                Err(ArtifactError::WrongFormat { .. })
            ));
        }
    }

    #[test]
    fn other_bytes_do_not_claim_the_backend() {
        assert!(!PeCoffBackend.detects(b"not an object"));
        assert!(matches!(
            PeCoffBackend.parse(b"not an object"),
            Err(ArtifactError::WrongFormat { .. })
        ));
    }

    /// Dispatch and this backend read a machine word the same way.
    #[test]
    fn a_reversed_machine_word_claims_neither_dispatch_nor_this_backend() {
        for prefix in [
            [0x4c, 0x01].as_slice(),
            [0x64, 0x86].as_slice(),
            [0x64, 0xaa].as_slice(),
            [0xaa, 0x64].as_slice(),
            [0x86, 0x64].as_slice(),
            b"unrelated bytes".as_slice(),
        ] {
            assert_eq!(
                PeCoffBackend.detects(prefix),
                crate::detect_format(prefix) == Some(ArtifactFormat::PeCoff),
                "{prefix:02x?}"
            );
        }
        assert!(!PeCoffBackend.detects(&[0xaa, 0x64]));
        assert!(matches!(
            PeCoffBackend.parse(&[0xaa, 0x64]),
            Err(ArtifactError::WrongFormat { .. })
        ));
    }

    #[test]
    fn a_pdb_is_not_guessed_for_a_coff_object() {
        let error = PeCoffBackend
            .parse_with_pdb(&coff_fixture(), Some(b"not a pdb"))
            .expect_err("COFF objects cannot have an external PDB companion");
        assert!(error.to_string().contains("COFF object"));
    }

    #[test]
    fn pdb_identity_requires_guid_and_accepts_a_newer_age() {
        assert!(pdb_identity_matches([1; 16], 3, [1; 16], 3));
        assert!(pdb_identity_matches([1; 16], 4, [1; 16], 3));
        assert!(!pdb_identity_matches([2; 16], 4, [1; 16], 3));
        assert!(!pdb_identity_matches([1; 16], 2, [1; 16], 3));
    }

    /// Changed fixture bytes still travel the whole parser.
    ///
    /// Generated input is only worth anything if it gets past the machine-word
    /// check, so this pins the reachability the property test below relies on:
    /// the altered instruction comes back through section iteration, symbol
    /// collection, and normalization.
    #[test]
    fn an_altered_fixture_is_read_through_sections_symbols_and_normalization() {
        let bytes = with_altered_instruction(coff_fixture());
        let ir = PeCoffBackend.parse(&bytes).expect("altered fixture parses");

        assert!(!ir.sections.is_empty(), "{ir:#?}");
        assert_eq!(ir.symbols.len(), 1, "{ir:#?}");
        assert_eq!(ir.symbols[0].code, vec![0x50, 0xc3]);
        assert_eq!(
            ir.symbols[0]
                .normalized
                .as_ref()
                .map(|value| value.version.as_str()),
            Some(PE_COFF_NORMALIZATION_VERSION)
        );
    }

    /// Replace the fixture's first instruction with another one-byte opcode.
    fn with_altered_instruction(mut bytes: Vec<u8>) -> Vec<u8> {
        let position = bytes
            .windows(2)
            .position(|window| window == [0x90, 0xc3])
            .expect("fixture carries its instruction bytes");
        bytes[position] = 0x50;
        bytes
    }

    /// Parse the fixture image against a PDB made of `modules`.
    fn parse_with_modules(modules: &[Module]) -> ArtifactIr {
        PeCoffBackend
            .parse_with_pdb(&pe_image(), Some(&pdb(modules)))
            .expect("an identified PDB never fails the image parse")
    }

    fn line_sources(ir: &ArtifactIr) -> Vec<(String, Option<u32>)> {
        ir.symbols
            .iter()
            .flat_map(|symbol| &symbol.inline_stack)
            .map(|frame| (frame.source.clone(), frame.line))
            .collect()
    }

    #[test]
    fn a_readable_pdb_attaches_its_rows_without_the_unreadable_flag() {
        let ir = parse_with_modules(&[Module::Line(7)]);

        assert!(!ir.capabilities.debug_info_unreadable, "{ir:#?}");
        assert_eq!(line_sources(&ir), [("a.c".to_owned(), Some(7))]);
    }

    /// After the identity check, a bad module keeps the symbols and the rows read so far.
    #[test]
    fn an_unreadable_module_keeps_symbols_and_earlier_rows_and_sets_the_flag() {
        for faults in [Module::CorruptLines, Module::MissingStream] {
            let ir = parse_with_modules(&[Module::Line(7), faults]);

            assert_eq!(ir.symbols.len(), 1, "{ir:#?}");
            assert!(ir.capabilities.symbols);
            assert!(ir.capabilities.debug_info_unreadable, "{ir:#?}");
            assert_eq!(line_sources(&ir), [("a.c".to_owned(), Some(7))]);
            assert_eq!(ir.source_mappings.len(), 1);
        }
    }

    /// A fault in the first module does not stop the modules after it from being read.
    #[test]
    fn a_module_after_an_unreadable_one_is_still_read() {
        let ir = parse_with_modules(&[Module::CorruptLines, Module::Line(9)]);

        assert!(ir.capabilities.debug_info_unreadable, "{ir:#?}");
        assert_eq!(line_sources(&ir), [("a.c".to_owned(), Some(9))]);
    }

    #[test]
    fn a_pdb_of_another_build_is_rejected_rather_than_flagged() {
        let mut bytes = pdb(&[Module::Line(7)]);
        let guid = pdb_fixture::GUID;
        let at = bytes
            .windows(guid.len())
            .position(|window| window == guid)
            .expect("the GUID is stored in the info stream");
        bytes[at] ^= 0xff;

        let error = PeCoffBackend
            .parse_with_pdb(&pe_image(), Some(&bytes))
            .expect_err("a mismatched PDB is not evidence");
        assert!(error.to_string().contains("does not match"), "{error}");
    }
}
