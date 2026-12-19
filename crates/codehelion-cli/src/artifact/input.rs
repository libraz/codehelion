//! Artifact input reading, format selection, and WASM source-map resolution.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path as FilePath;

use anyhow::{Context, Result, bail};
use codehelion_artifact::archive::ArchiveBackend;
use codehelion_artifact::compression::{CompressionAlgorithm, compressed_sizes};
use codehelion_artifact::dwarf::DwarfBudget;
use codehelion_artifact::elf::ElfBackend;
use codehelion_artifact::macho::MachOBackend;
use codehelion_artifact::pe::PeCoffBackend;
use codehelion_artifact::wasm::WasmBackend;
use codehelion_artifact::{
    ArtifactBackend, ArtifactFormat as BinaryFormat, ArtifactIr, detect_format,
};
use codehelion_store::artifact::ArtifactAnalysisSourceMapReason as SourceMapReason;

use super::{
    ArtifactContainment, SourceMapLocation, SourceMapResolution, SourceMapResolutionStatus,
};
use crate::cli::{ArtifactArgs, ArtifactCompareArgs, ArtifactInputFormat};

pub(super) fn untrusted_containment(args: &ArtifactArgs) -> Option<ArtifactContainment> {
    untrusted_ceilings(
        args.untrusted,
        args.max_bytes,
        args.timeout_seconds,
        args.max_memory_bytes,
    )
}

/// The `artifact compare` twin of [`untrusted_containment`]: both artifacts
/// were clamped under the same `--untrusted` preset, so one containment
/// statement covers the whole comparison.
pub(super) fn compare_untrusted_containment(
    args: &ArtifactCompareArgs,
) -> Option<ArtifactContainment> {
    untrusted_ceilings(
        args.untrusted,
        args.max_bytes,
        args.timeout_seconds,
        args.max_memory_bytes,
    )
}

/// Which ceiling each `--untrusted` preset installs, stated once for every
/// command that installs them.
///
/// `None` for a run nobody asked to contain, and for one that named no memory
/// ceiling: the memory limit is part of the preset rather than optional, so a
/// run without one was never under it.
pub(super) fn untrusted_ceilings(
    untrusted: bool,
    max_bytes: u64,
    timeout_seconds: u64,
    max_memory_bytes: Option<u64>,
) -> Option<ArtifactContainment> {
    if !untrusted {
        return None;
    }
    let memory = max_memory_bytes?;
    Some(ArtifactContainment {
        max_input_bytes: max_bytes,
        worker_timeout_seconds: timeout_seconds,
        worker_memory_limit_bytes: memory,
        max_debug_derived_items: max_bytes,
    })
}

#[allow(clippy::too_many_arguments)] // Each input is a separate command-line choice.
pub(super) fn inspect(
    path: &std::path::Path,
    max_bytes: u64,
    required_format: Option<ArtifactInputFormat>,
    debug_file: Option<&std::path::Path>,
    architecture: Option<&str>,
    compression: &[CompressionAlgorithm],
    without_debug: bool,
    compression_stage: &str,
) -> Result<ArtifactIr> {
    // A ceiling on the bytes an artifact may be read from is a ceiling on the
    // structures those bytes expand into: each takes at least a byte of debug
    // information to describe. It applies on every run, not only `--untrusted`.
    let budget = DwarfBudget::within(max_bytes);
    let bytes = read_artifact_input(path, max_bytes, "artifact")?;
    let (debug_companion, automatically_discovered) = match debug_file {
        Some(path) => (
            Some(read_artifact_input(
                path,
                max_bytes,
                "external debug companion",
            )?),
            None,
        ),
        None => match discover_macho_dsym(path, &bytes, max_bytes) {
            Some(companion) => (Some(companion.bytes), Some(companion.path)),
            None => (None, None),
        },
    };
    let mut artifact = match parse_input_format_within(
        &bytes,
        required_format,
        debug_companion.as_deref(),
        architecture,
        budget,
    ) {
        Ok(artifact) => artifact,
        Err(error) if let Some(path) = automatically_discovered => {
            // An automatically discovered bundle is optional evidence. Its
            // malformed bytes or a stale UUID must not make a valid artifact
            // unanalyzable; an explicitly supplied companion remains strict.
            let artifact =
                parse_input_format_within(&bytes, required_format, None, architecture, budget)?;
            eprintln!(
                "warning: automatically discovered dSYM {} was ignored: {error}",
                path.display()
            );
            artifact
        }
        Err(error) => return Err(error),
    };
    if without_debug && artifact.format != BinaryFormat::Wasm {
        bail!("--compressed-without-debug is only supported for WebAssembly artifacts");
    }
    // Measured here because the bytes are not kept past this function.
    if !compression.is_empty() {
        super::worker::set_stage(compression_stage);
        artifact.compressed_sizes = compressed_sizes(&bytes, compression)?;
        if without_debug {
            // A module with no debug section keeps its whole-artifact length.
            let stripped = codehelion_artifact::wasm::without_debug_sections(&bytes)?
                .map(|stripped| compressed_sizes(&stripped, compression))
                .transpose()?;
            for size in &mut artifact.compressed_sizes {
                let measured = stripped
                    .iter()
                    .flatten()
                    .find(|stripped| stripped.algorithm == size.algorithm)
                    .map_or(size.bytes, |stripped| stripped.bytes);
                size.without_debug_sections_bytes = Some(measured);
            }
        }
    }
    Ok(artifact)
}

/// One conventional dSYM companion discovered next to a Mach-O artifact.
pub(super) struct DiscoveredDsym {
    path: std::path::PathBuf,
    bytes: Vec<u8>,
}

/// Read the conventional sibling dSYM image only when it stays within the
/// configured input limit. This performs no directory traversal: a Mach-O
/// artifact named `app` maps to exactly `app.dSYM/Contents/Resources/DWARF/app`.
pub(super) fn discover_macho_dsym(
    path: &FilePath,
    artifact: &[u8],
    max_bytes: u64,
) -> Option<DiscoveredDsym> {
    if detect_format(artifact) != Some(BinaryFormat::MachO) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let candidate = path
        .with_file_name(format!("{name}.dSYM"))
        .join("Contents/Resources/DWARF")
        .join(name);
    read_artifact_input(&candidate, max_bytes, "automatically discovered dSYM")
        .ok()
        .map(|bytes| DiscoveredDsym {
            path: candidate,
            bytes,
        })
}

/// Read one regular artifact-side input under the same explicit size ceiling.
///
/// The byte count comes from the read itself, rather than filesystem metadata:
/// special files can report a misleading or zero length. Reading one extra
/// byte bounds memory before reporting an oversized regular file.
pub(super) fn read_artifact_input(
    path: &std::path::Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading {label} metadata {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{label} {} is not a regular file", path.display());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .with_context(|| format!("opening {label} {}", path.display()))?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!(
            "{label} {} exceeds the configured maximum of {max_bytes} bytes",
            path.display(),
        );
    }
    Ok(bytes)
}

/// Resolve source maps declared by a WASM artifact without ever fetching a URI.
///
/// Only a relative reference that resolves inside the artifact's directory is
/// read. The source map's source contents are deliberately neither loaded nor
/// included in the report.
pub(super) fn resolve_wasm_source_maps(
    artifact_path: &FilePath,
    artifact: &ArtifactIr,
    max_bytes: u64,
) -> Vec<SourceMapResolution> {
    if artifact.format != BinaryFormat::Wasm {
        return Vec::new();
    }
    resolve_distinct_source_maps(artifact_path, artifact, max_bytes, load_source_map)
}

/// Resolve each distinct map file once, however many spellings name it.
///
/// A module can repeat a reference, or spell one file several ways, so the
/// canonical path inside the artifact directory is the identity: the first
/// spelling carries the outcome and later spellings of that file add nothing.
/// References that never reach a file are keyed by their own text.
fn resolve_distinct_source_maps(
    artifact_path: &FilePath,
    artifact: &ArtifactIr,
    max_bytes: u64,
    mut load: impl FnMut(&FilePath, &str, u64) -> SourceMapResolution,
) -> Vec<SourceMapResolution> {
    let mut seen_uris = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut seen_reasons = BTreeSet::new();
    let mut resolutions = Vec::new();
    for mapping in &artifact.source_mappings {
        let uri = mapping.uri.as_str();
        if !seen_uris.insert(uri) {
            continue;
        }
        match locate_source_map(artifact_path, uri) {
            Ok(path) => {
                if seen_files.insert(path.clone()) {
                    resolutions.push(load(&path, uri, max_bytes));
                }
            }
            // One row per reason: a crafted artifact cannot grow the report by
            // naming ever more files that are not there.
            Err(reason) => {
                if seen_reasons.insert(reason.as_sql()) {
                    resolutions.push(unavailable(uri, reason));
                }
            }
        }
    }
    resolutions
}

fn unavailable(uri: &str, reason: SourceMapReason) -> SourceMapResolution {
    // The reasons come from the stored vocabulary, so what a report prints,
    // what the database accepts, and what a re-render reads back are one list.
    SourceMapResolution {
        uri: uri.to_owned(),
        status: SourceMapResolutionStatus::Unavailable {
            reason: reason.as_sql(),
        },
    }
}

/// Resolve one reference to a canonical file inside the artifact directory.
fn locate_source_map(
    artifact_path: &FilePath,
    uri: &str,
) -> std::result::Result<std::path::PathBuf, SourceMapReason> {
    if uri.starts_with("data:")
        || uri.starts_with("//")
        || uri.contains("://")
        || FilePath::new(uri).is_absolute()
    {
        return Err(SourceMapReason::NonLocalReference);
    }
    let Some(parent) = artifact_path.parent() else {
        return Err(SourceMapReason::ArtifactParentUnavailable);
    };
    // A bare filename's parent is the empty path, not the current directory,
    // even though that is where it resolves. Left as-is, canonicalizing it
    // fails and blames a parent that is not in fact unavailable.
    let parent = if parent.as_os_str().is_empty() {
        FilePath::new(".")
    } else {
        parent
    };
    let Ok(root) = codehelion_core::paths::canonical(parent) else {
        return Err(SourceMapReason::ArtifactParentUnavailable);
    };
    let Ok(path) = codehelion_core::paths::canonical(&parent.join(uri)) else {
        return Err(SourceMapReason::MapNotFound);
    };
    if !path.starts_with(&root) {
        return Err(SourceMapReason::OutsideArtifactDirectory);
    }
    Ok(path)
}

/// Read and decode one already-confined map file.
fn load_source_map(path: &FilePath, uri: &str, max_bytes: u64) -> SourceMapResolution {
    let unavailable = |reason| unavailable(uri, reason);
    let Ok(metadata) = fs::metadata(path) else {
        return unavailable(SourceMapReason::MapNotReadable);
    };
    if !metadata.is_file() {
        return unavailable(SourceMapReason::MapNotReadable);
    }
    if metadata.len() > max_bytes {
        return unavailable(SourceMapReason::MapExceedsSizeLimit);
    }
    let Ok(bytes) = read_artifact_input(path, max_bytes, "source map") else {
        return unavailable(SourceMapReason::MapNotReadable);
    };
    match sourcemap::decode_slice(&bytes) {
        Ok(sourcemap::DecodedMap::Regular(map)) => {
            let sources = map
                .sources()
                .map(ToOwned::to_owned)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let locations = map
                .tokens()
                .filter(|token| token.get_dst_line() == 0)
                .filter_map(|token| {
                    token.get_source().map(|source_url| SourceMapLocation {
                        generated_offset: u64::from(token.get_dst_col()),
                        source_url: source_url.to_owned(),
                        source_line: token.get_src_line().checked_add(1),
                    })
                })
                .collect();
            SourceMapResolution {
                uri: uri.to_owned(),
                status: SourceMapResolutionStatus::Resolved {
                    local_path: path.display().to_string(),
                    sources,
                    locations,
                },
            }
        }
        Ok(_) => unavailable(SourceMapReason::UnsupportedSourceMapKind),
        Err(_) => unavailable(SourceMapReason::InvalidSourceMap),
    }
}

pub(super) fn source_map_locations(source_maps: &[SourceMapResolution]) -> Vec<SourceMapLocation> {
    source_maps
        .iter()
        .flat_map(|resolution| match &resolution.status {
            SourceMapResolutionStatus::Resolved { locations, .. } => locations.iter(),
            SourceMapResolutionStatus::Unavailable { .. } => [].iter(),
        })
        .cloned()
        .collect()
}

/// Read one artifact, bounding what its debug information may expand into.
///
/// `budget` is the ceiling on structures derived from debug bytes. It travels
/// with the parse rather than being a property of the backend, because the
/// same backend reads a tree the operator vouches for and one they do not.
pub(super) fn parse_input_format_within(
    bytes: &[u8],
    required_format: Option<ArtifactInputFormat>,
    debug_companion: Option<&[u8]>,
    architecture: Option<&str>,
    budget: DwarfBudget,
) -> Result<ArtifactIr> {
    let detected = detect_format(bytes).ok_or_else(|| {
        anyhow::anyhow!("could not recognise input as a supported artifact format")
    })?;
    let format = required_format.map_or(detected, input_format);
    if format != detected {
        bail!("detected input format {detected} conflicts with requested input format {format}");
    }
    parse(format, bytes, debug_companion, architecture, budget)
}

/// The same read, under what this build can afford rather than what an
/// operator narrowed.
#[cfg(test)]
pub(super) fn parse_input_format(
    bytes: &[u8],
    required_format: Option<ArtifactInputFormat>,
    debug_companion: Option<&[u8]>,
    architecture: Option<&str>,
) -> Result<ArtifactIr> {
    parse_input_format_within(
        bytes,
        required_format,
        debug_companion,
        architecture,
        DwarfBudget::within(u64::MAX),
    )
}

pub(super) const fn input_format(format: ArtifactInputFormat) -> BinaryFormat {
    match format {
        ArtifactInputFormat::Wasm => BinaryFormat::Wasm,
        ArtifactInputFormat::Elf => BinaryFormat::Elf,
        ArtifactInputFormat::MachO => BinaryFormat::MachO,
        ArtifactInputFormat::Archive => BinaryFormat::Archive,
        ArtifactInputFormat::PeCoff => BinaryFormat::PeCoff,
    }
}

pub(super) fn parse(
    format: BinaryFormat,
    bytes: &[u8],
    debug_companion: Option<&[u8]>,
    architecture: Option<&str>,
    budget: DwarfBudget,
) -> Result<ArtifactIr> {
    if architecture.is_some() && format != BinaryFormat::MachO {
        bail!("--arch is only supported for Mach-O artifacts");
    }
    match format {
        BinaryFormat::Wasm => {
            if debug_companion.is_some() {
                bail!("--debug-file is only supported for ELF, Mach-O, and PE artifacts");
            }
            // A WebAssembly module carries no DWARF, so nothing here expands
            // out of debug bytes and the budget has nothing to bound.
            WasmBackend.parse(bytes).map_err(Into::into)
        }
        BinaryFormat::Elf => ElfBackend
            .parse_within(bytes, debug_companion, budget)
            .map_err(Into::into),
        BinaryFormat::MachO => MachOBackend
            .parse_within(bytes, debug_companion, architecture, budget)
            .map_err(Into::into),
        BinaryFormat::PeCoff => PeCoffBackend
            .parse_within(bytes, debug_companion, budget)
            .map_err(Into::into),
        BinaryFormat::Archive => {
            if debug_companion.is_some() {
                bail!("--debug-file is not supported for archive artifacts");
            }
            ArchiveBackend
                .parse_within(bytes, budget)
                .map_err(Into::into)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_reference_repeated_by_the_artifact_is_resolved_once() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_path = directory.path().join("module.wasm");
        fs::write(&artifact_path, b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            directory.path().join("module.wasm.map"),
            br#"{"version":3,"sources":["src/lib.rs"],"names":[],"mappings":"YAIA"}"#,
        )
        .unwrap();
        let mut artifact = ArtifactIr::empty(BinaryFormat::Wasm, b"fixture");
        for _ in 0..1000 {
            artifact
                .source_mappings
                .push(codehelion_artifact::ArtifactSourceMapping {
                    uri: "module.wasm.map".to_owned(),
                });
        }

        let maps = resolve_wasm_source_maps(&artifact_path, &artifact, 1024);

        assert_eq!(maps.len(), 1);
        assert_eq!(source_map_locations(&maps).len(), 1);
    }

    #[test]
    fn alias_spellings_of_one_map_file_are_decoded_once() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_path = directory.path().join("module.wasm");
        fs::write(&artifact_path, b"\0asm\x01\0\0\0").unwrap();
        fs::create_dir(directory.path().join("sub")).unwrap();
        let body = br#"{"version":3,"sources":["src/lib.rs"],"names":[],"mappings":"YAIA"}"#;
        fs::write(directory.path().join("app.map"), body).unwrap();
        fs::write(directory.path().join("other.map"), body).unwrap();
        let mut artifact = ArtifactIr::empty(BinaryFormat::Wasm, b"fixture");
        for uri in [
            "app.map",
            "./app.map",
            "sub/../app.map",
            "./sub/../app.map",
            "other.map",
        ] {
            artifact
                .source_mappings
                .push(codehelion_artifact::ArtifactSourceMapping {
                    uri: uri.to_owned(),
                });
        }

        let mut loaded = Vec::new();
        let maps =
            resolve_distinct_source_maps(&artifact_path, &artifact, 1024, |path, uri, max| {
                loaded.push(path.to_owned());
                load_source_map(path, uri, max)
            });

        assert_eq!(loaded.len(), 2);
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].uri, "app.map");
        assert_eq!(maps[1].uri, "other.map");
        assert_eq!(source_map_locations(&maps).len(), 2);
    }

    #[test]
    fn references_that_reach_no_file_are_kept_once_per_reason() {
        let directory = tempfile::tempdir().unwrap();
        let artifact_path = directory.path().join("module.wasm");
        fs::write(&artifact_path, b"\0asm\x01\0\0\0").unwrap();
        let mut artifact = ArtifactIr::empty(BinaryFormat::Wasm, b"fixture");
        let mut uris: Vec<String> = (0..500).map(|n| format!("missing-{n}.map")).collect();
        uris.extend((0..500).map(|n| format!("https://example.invalid/{n}.map")));
        for uri in uris {
            artifact
                .source_mappings
                .push(codehelion_artifact::ArtifactSourceMapping { uri });
        }

        let maps =
            resolve_distinct_source_maps(&artifact_path, &artifact, 1024, |path, uri, max| {
                load_source_map(path, uri, max)
            });

        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].uri, "missing-0.map");
        assert_eq!(maps[1].uri, "https://example.invalid/0.map");
    }
}
