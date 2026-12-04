//! Project discovery: turning a directory tree into the set of source units the
//! Fast source-audit engine will analyse.
//!
//! Discovery is filesystem-only. It reads source files, Cargo manifests and, if
//! present, a `compile_commands.json`; it never executes build scripts,
//! procedural macros or any target code. It is also where files are
//! pre-suppressed: generated files, binary files and files over the size
//! ceiling are excluded before any clone candidate is generated, and every
//! excluded file is accounted for so nothing is dropped silently. Each result
//! is attributed to a single implicit [`BuildVariant`], so results from
//! different variants are never conflated.

mod build_config;
mod build_variant;
mod cargo;
mod compile_commands;
mod generated;
mod language;
mod source_unit;
mod walk;

pub use build_config::{
    BuildConfiguration, CppBuild, EXCLUDED, EXCLUDED_WITH_VALUE, RustBuild, Setting, Shape,
    content_hash,
};
pub use build_variant::{AnalysisMode, BuildVariant, NORMALIZATION_VERSION, Partition, partition};
pub use cargo::{CargoLayout, PackageInfo};
pub use compile_commands::{CompileCommands, CompileCommandsError, CompileEntry};
pub use generated::{DEFAULT_MARKERS, DEFAULT_SCAN_LINES, GeneratedMarkers};
pub use language::{Classification, HeaderEvidence, HeaderPolicy, Language, LanguageSelection};
pub use source_unit::{ContentHash, SourceUnit, TargetKind};

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use self::walk::WalkSettings;

/// Default per-file size ceiling, in bytes.
///
/// Files larger than this are skipped: they are almost always generated tables
/// or vendored blobs, and pairing every fragment of a multi-megabyte file
/// dominates the candidate budget.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Bytes of a file's head inspected for the binary check and generated markers.
const HEAD_BYTES: usize = 8 * 1024;

/// Settings that control a discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Honour `.gitignore` and related ignore files (default `true`).
    pub respect_gitignore: bool,
    /// Per-file size ceiling in bytes.
    pub max_file_bytes: u64,
    /// How to classify bare `.h` headers.
    pub header_policy: HeaderPolicy,
    /// Languages to enumerate.
    pub languages: LanguageSelection,
    /// Markers that flag a file as generated.
    pub generated_markers: GeneratedMarkers,
    /// Compilation database to use instead of an automatically discovered
    /// `compile_commands.json`.
    pub compile_commands: Option<PathBuf>,
    /// Whether the source walker follows symbolic links.
    pub follow_links: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            header_policy: HeaderPolicy::default(),
            languages: LanguageSelection::default(),
            generated_markers: GeneratedMarkers::default(),
            compile_commands: None,
            follow_links: false,
        }
    }
}

/// Counts of files excluded for reasons other than being generated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkipReport {
    /// Source candidates past the size ceiling.
    ///
    /// Metadata is counted by [`Self::oversized_metadata`] instead: a
    /// compilation database too large to read is a lost build description, not
    /// a source file missing from the comparison.
    pub too_large: u64,
    /// Recognised metadata files past the size ceiling.
    ///
    /// A compilation database counted here is also named by
    /// [`DiscoveryReport::compile_commands_error`]; a Cargo manifest counted
    /// here contributed no package attribution.
    pub oversized_metadata: u64,
    /// Files that looked binary (a NUL byte in their head).
    pub binary: u64,
    /// Files that could not be read: a read that failed, and a source path
    /// that is not a regular file at all.
    ///
    /// A FIFO, socket or device node carrying a source extension is counted
    /// here rather than opened — reading one is what a read-only walk must not
    /// do. It is kept apart from [`Self::walk_errors`], which is about
    /// traversing directories rather than about one named path.
    pub unreadable: u64,
    /// Source files excluded because their language was disabled.
    pub language_excluded: u64,
    /// Symbolic links the walker counted instead of walking.
    ///
    /// The three fields below break this total down by what the link names.
    pub symlinks: u64,
    /// Symbolic links that name a file.
    pub symlink_files: u64,
    /// Symbolic links that name a directory.
    pub symlink_directories: u64,
    /// Symbolic links whose own entry could not be read, so they name neither
    /// a file nor a directory the walk could see.
    pub symlink_unresolved: u64,
    /// Directory entries the walker could not read.
    pub walk_errors: u64,
}

impl SkipReport {
    /// Total number of skipped entries.
    ///
    /// The symbolic-link breakdown is not added again: [`Self::symlinks`]
    /// already counts every link once.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.too_large
            + self.oversized_metadata
            + self.binary
            + self.unreadable
            + self.language_excluded
            + self.symlinks
            + self.walk_errors
    }
}

/// The outcome of a discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    /// Source units selected for analysis, ordered by relative path.
    pub units: Vec<SourceUnit>,
    /// The implicit build variant every unit is attributed to.
    pub build_variant: BuildVariant,
    /// The language bare `.h` headers were read as: what the configured
    /// [`HeaderPolicy`] named, or what the tree pointed to when the policy
    /// left it to detection.
    pub header_language: Language,
    /// Cargo packages recognised in the tree, ordered by name.
    pub packages: Vec<PackageInfo>,
    /// Relative paths excluded because they are generated, ordered by path.
    pub suppressed_generated: Vec<PathBuf>,
    /// Counts of files skipped for other reasons.
    pub skipped: SkipReport,
    /// Parsed compilation database, if one was found and read successfully.
    pub compile_commands: Option<CompileCommands>,
    /// A compilation database found during discovery but not usable for
    /// semantic analysis.
    pub compile_commands_error: Option<CompileCommandsDiagnostic>,
}

/// A compilation database that discovery found but could not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileCommandsDiagnostic {
    /// The database path selected during discovery.
    pub path: PathBuf,
    /// The user-facing reason the database could not be used.
    pub message: String,
}

/// A failure that prevents discovery from running at all.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// The scan root does not exist, could not be resolved, or is not a
    /// directory.
    #[error("resolving scan root {path}: {source}")]
    Root {
        /// The path that could not be resolved.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Discover the source units under `root`.
///
/// The tree is traversed once. Generated, binary and oversized files are
/// excluded and accounted for; the returned [`DiscoveryReport`] lists the
/// selected units in a deterministic order.
///
/// # Errors
///
/// Returns [`DiscoveryError`] if `root` cannot be resolved to a directory.
#[allow(
    clippy::too_many_lines,
    reason = "discovery keeps traversal accounting and the single-read source handoff together"
)]
pub fn discover(root: &Path, config: &DiscoveryConfig) -> Result<DiscoveryReport, DiscoveryError> {
    let root = crate::paths::canonical(root).map_err(|source| DiscoveryError::Root {
        path: root.to_path_buf(),
        source,
    })?;
    if !root.is_dir() {
        return Err(DiscoveryError::Root {
            path: root,
            source: std::io::Error::from(std::io::ErrorKind::NotADirectory),
        });
    }

    let settings = WalkSettings {
        respect_gitignore: config.respect_gitignore,
        max_file_bytes: config.max_file_bytes,
        header_policy: config.header_policy,
        selection: config.languages,
        follow_links: config.follow_links,
    };
    let walked = walk::collect(&root, &settings);
    let mut skipped = SkipReport {
        too_large: walked.too_large,
        oversized_metadata: walked.oversized_metadata,
        language_excluded: walked.language_excluded,
        unreadable: walked.special_files,
        symlinks: walked.symlinks,
        symlink_files: walked.symlink_files,
        symlink_directories: walked.symlink_directories,
        symlink_unresolved: walked.symlink_unresolved,
        walk_errors: walked.walk_errors,
        ..SkipReport::default()
    };
    let header_evidence = walked.evidence.verdict();
    let manifests = walked.manifests;
    let compile_candidates = walked.compile_commands;
    // Settle the bare `.h` headers before anything reads them: the grammar a
    // header is parsed with is part of the build variant, so it is one
    // decision for the whole run rather than a per-file guess. An explicit
    // policy is the answer where there is one; detection only fills the gap.
    let loaded = read_candidates(walked.candidates, config.max_file_bytes, &mut skipped);
    let header_language = header_vote(config.header_policy, header_evidence, &loaded);
    let layout = CargoLayout::from_manifests(&manifests, config.max_file_bytes);
    let compile_commands_path = config.compile_commands.as_ref().map_or_else(
        || select_compile_commands(&root, compile_candidates),
        |path| Some(resolve_compile_commands_path(&root, path)),
    );
    let (compile_commands, compile_commands_error) = compile_commands_path.map_or_else(
        || (None, None),
        |path| match CompileCommands::read_with_limit(&path, config.max_file_bytes) {
            Ok(database) => (Some(database), None),
            Err(error) => (
                None,
                Some(CompileCommandsDiagnostic {
                    path,
                    message: error.to_string(),
                }),
            ),
        },
    );

    let mut units = Vec::new();
    let mut suppressed_generated = Vec::new();

    for (candidate, bytes) in loaded {
        let classification = candidate.classification.settled(header_language);
        // The walk let a header through while either C or C++ was enabled,
        // because it did not yet know which one it was.
        if !config.languages.includes(classification.language) {
            skipped.language_excluded += 1;
            continue;
        }
        let head = &bytes[..bytes.len().min(HEAD_BYTES)];
        if head.contains(&0) {
            skipped.binary += 1;
            continue;
        }
        if config
            .generated_markers
            .is_generated(&String::from_utf8_lossy(head))
        {
            suppressed_generated.push(candidate.relative_path);
            continue;
        }
        let content_hash = ContentHash::of(&bytes);
        let (package, target_kind) = layout.classify(&candidate.absolute_path);
        let crate_name = layout.crate_name(&candidate.absolute_path);
        units.push(SourceUnit {
            relative_path: candidate.relative_path,
            absolute_path: candidate.absolute_path,
            language: classification.language,
            is_header: classification.is_header,
            content_hash,
            byte_len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            source_bytes: Arc::from(bytes),
            package,
            crate_name,
            target_kind,
        });
    }

    units.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    suppressed_generated.sort();

    Ok(DiscoveryReport {
        units,
        build_variant: BuildVariant::fast(config.languages, header_language),
        header_language,
        packages: layout.packages(),
        suppressed_generated,
        skipped,
        compile_commands,
        compile_commands_error,
    })
}

/// Read every candidate the walk kept, keeping the bytes of the ones within
/// the size ceiling and accounting for the rest in `skipped`.
///
/// A candidate the read finds oversized is counted as such and dropped, so it
/// reaches neither the units nor the header evidence.
fn read_candidates(
    candidates: Vec<walk::Candidate>,
    max_file_bytes: u64,
    skipped: &mut SkipReport,
) -> Vec<(walk::Candidate, Vec<u8>)> {
    let mut loaded = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        match read_within_ceiling(&candidate.absolute_path, max_file_bytes) {
            Ok(Some(bytes)) => loaded.push((candidate, bytes)),
            Ok(None) => skipped.too_large += 1,
            Err(_) => skipped.unreadable += 1,
        }
    }
    loaded
}

/// Read at most one byte past `max_file_bytes`, so the ceiling is enforced by
/// the read itself rather than by the size the walk was told.
///
/// The walk decides from a file's metadata, and a file being written while the
/// tree is traversed can be larger by the time it is opened. Reading it whole
/// would hold it for the rest of the scan, which is exactly the cost the
/// ceiling exists to bound. `Ok(None)` reports a file the read measured as
/// over the ceiling; I/O failures stay distinct so an unreadable file is still
/// accounted for as one.
fn read_within_ceiling(path: &Path, max_file_bytes: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max_file_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= max_file_bytes).then_some(bytes))
}

fn resolve_compile_commands_path(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn select_compile_commands(root: &Path, mut candidates: Vec<PathBuf>) -> Option<PathBuf> {
    candidates.sort_by(|left, right| {
        compile_commands_depth(root, left)
            .cmp(&compile_commands_depth(root, right))
            .then_with(|| left.cmp(right))
    });
    candidates.into_iter().next()
}

fn compile_commands_depth(root: &Path, path: &Path) -> usize {
    path.strip_prefix(root)
        .map_or(usize::MAX, |relative| relative.components().count())
}

/// The one decision on how bare `.h` headers are read, and so the header
/// language recorded in the build variant.
///
/// It is a function of the bare headers actually read: with none, nothing was
/// read differently, so the answer is the constant [`Language::C`] whatever the
/// policy or the other C and C++ files, and a Rust-only tree keeps one variant
/// when a C++ file is added. With some, an explicit policy answers, then the
/// tree's evidence, then [`headers_read_alone`].
fn header_vote(
    policy: HeaderPolicy,
    evidence: Option<Language>,
    loaded: &[(walk::Candidate, Vec<u8>)],
) -> Language {
    if !loaded
        .iter()
        .any(|(candidate, _)| candidate.classification.provisional)
    {
        return Language::C;
    }
    match policy {
        HeaderPolicy::C => Language::C,
        HeaderPolicy::Cpp => Language::Cpp,
        HeaderPolicy::Detect => evidence.unwrap_or_else(|| headers_read_alone(loaded)),
    }
}

/// Settle bare `.h` headers from the headers themselves, for a tree that has
/// nothing else to settle them from.
///
/// Reached only when no `.c`, `.cpp` or unambiguously-extended header was
/// found at all, which in practice means a header-only library: every line the
/// run will read is in these files, so the grammar is the whole result rather
/// than a detail of it. Each header is read for a C++-only spelling and the
/// first one that speaks decides — `language::speaks_cpp` says why one is
/// enough, and why C is the answer when none of them says otherwise.
fn headers_read_alone(candidates: &[(walk::Candidate, Vec<u8>)]) -> Language {
    for (candidate, bytes) in candidates {
        if !candidate.classification.provisional {
            continue;
        }
        if language::speaks_cpp(&String::from_utf8_lossy(bytes)) {
            return Language::Cpp;
        }
    }
    Language::C
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;

    /// Build a small tree and return its root. The temp dir is returned too so
    /// the caller keeps it alive for the duration of the test.
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        (dir, root)
    }

    #[test]
    fn enumerates_sources_with_package_and_target_attribution() {
        let (_guard, root) = fixture();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.units.len(), 2);
        assert_eq!(report.packages.len(), 1);
        assert_eq!(report.packages[0].name, "demo");

        let lib = report
            .units
            .iter()
            .find(|u| u.relative_path == Path::new("src/lib.rs"))
            .unwrap();
        assert_eq!(lib.language, Language::Rust);
        assert_eq!(lib.package.as_deref(), Some("demo"));
        assert_eq!(lib.target_kind, TargetKind::Library);

        let main = report
            .units
            .iter()
            .find(|u| u.relative_path == Path::new("src/main.rs"))
            .unwrap();
        assert_eq!(main.target_kind, TargetKind::Binary);
    }

    #[test]
    fn source_bytes_are_the_bytes_the_discovery_hash_describes() {
        let (_guard, root) = fixture();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        for unit in &report.units {
            assert_eq!(unit.content_hash, ContentHash::of(&unit.source_bytes));
        }
    }

    /// Discovery is where the package layout is read, so it is where a file
    /// learns the crate a compiler would be asked about. The package name and
    /// the crate name are spelled differently here, so a unit that carried the
    /// package instead would fail rather than pass by looking alike.
    #[test]
    fn a_unit_carries_the_crate_a_compiler_knows_it_by() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"my-demo\"\n").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn a() {}\n").unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        let lib = &report.units[0];
        assert_eq!(lib.package.as_deref(), Some("my-demo"));
        assert_eq!(lib.crate_name.as_deref(), Some("my_demo"));
    }

    #[test]
    fn units_are_ordered_by_relative_path() {
        let (_guard, root) = fixture();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        let paths: Vec<_> = report.units.iter().map(|u| &u.relative_path).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
    }

    #[test]
    fn generated_files_are_suppressed_and_counted_not_dropped() {
        let (_guard, root) = fixture();
        fs::write(root.join("src/gen.rs"), "// @generated\npub fn g() {}\n").unwrap();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert!(
            report
                .units
                .iter()
                .all(|u| u.relative_path != Path::new("src/gen.rs"))
        );
        assert_eq!(
            report.suppressed_generated,
            vec![PathBuf::from("src/gen.rs")]
        );
    }

    /// The binding generators are what makes a foreign-function crate mostly
    /// machine output, and none of them writes the banner the code generators
    /// settled on. A tree of bindings that reaches the units is a tree whose
    /// whole report is about the generator.
    #[test]
    fn bindings_are_suppressed_though_their_banner_follows_no_convention() {
        let (_guard, root) = fixture();
        fs::write(
            root.join("src/bindings.rs"),
            "/* automatically generated by rust-bindgen 0.72.1 */\npub fn b() {}\n",
        )
        .unwrap();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(
            report.suppressed_generated,
            vec![PathBuf::from("src/bindings.rs")]
        );
    }

    #[test]
    fn binary_files_are_skipped() {
        let (_guard, root) = fixture();
        fs::write(root.join("src/blob.rs"), [0u8, 1, 2, 3, 0]).unwrap();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.skipped.binary, 1);
        assert!(
            report
                .units
                .iter()
                .all(|u| u.relative_path != Path::new("src/blob.rs"))
        );
    }

    #[test]
    fn oversized_files_are_skipped() {
        let (_guard, root) = fixture();
        fs::write(root.join("src/big.rs"), vec![b'x'; 4096]).unwrap();
        let config = DiscoveryConfig {
            max_file_bytes: 1024,
            ..DiscoveryConfig::default()
        };
        let report = discover(&root, &config).unwrap();
        assert_eq!(report.skipped.too_large, 1);
        assert!(
            report.units.iter().all(|unit| unit.byte_len <= 1024
                && u64::try_from(unit.source_bytes.len()).unwrap() <= 1024),
            "no unit carries more bytes than the ceiling allows"
        );
    }

    /// A candidate the walk let through because its metadata said it fitted,
    /// and which the read then finds over the ceiling — a file still being
    /// written while the tree was traversed. The read's measurement is the one
    /// that decides, so the file is counted as oversized and its bytes are not
    /// retained for the rest of the run.
    #[test]
    fn a_candidate_the_read_finds_oversized_is_counted_and_dropped() {
        let (_guard, root) = fixture();
        let grown = root.join("src/grown.rs");
        fs::write(&grown, vec![b'x'; 4096]).unwrap();
        let candidate = walk::Candidate {
            relative_path: PathBuf::from("src/grown.rs"),
            absolute_path: grown,
            classification: Classification {
                language: Language::Rust,
                is_header: false,
                provisional: false,
            },
        };
        let mut skipped = SkipReport::default();

        let loaded = read_candidates(vec![candidate], 1024, &mut skipped);

        assert!(loaded.is_empty(), "no oversized bytes reach the units");
        assert_eq!(skipped.too_large, 1);
        assert_eq!(skipped.unreadable, 0);
    }

    /// A candidate that cannot be opened at all is a different outcome from one
    /// that is too large, and each keeps its own count.
    #[test]
    fn a_candidate_that_vanished_after_the_walk_is_counted_as_unreadable() {
        let (_guard, root) = fixture();
        let candidate = walk::Candidate {
            relative_path: PathBuf::from("src/gone.rs"),
            absolute_path: root.join("src/gone.rs"),
            classification: Classification {
                language: Language::Rust,
                is_header: false,
                provisional: false,
            },
        };
        let mut skipped = SkipReport::default();

        let loaded = read_candidates(vec![candidate], 1024, &mut skipped);

        assert!(loaded.is_empty());
        assert_eq!(skipped.unreadable, 1);
        assert_eq!(skipped.too_large, 0);
    }

    /// The ceiling is a ceiling on what is read, not only on what is kept: one
    /// byte past it is enough to reject a file, and the read stops there.
    #[test]
    fn a_source_read_stops_one_byte_past_the_ceiling() {
        let (_guard, root) = fixture();
        let path = root.join("src/wide.rs");
        fs::write(&path, vec![b'x'; 257]).unwrap();

        assert_eq!(read_within_ceiling(&path, 256).unwrap(), None);
        assert_eq!(
            read_within_ceiling(&path, 257).unwrap().as_deref(),
            Some(&[b'x'; 257][..])
        );
    }

    /// Metadata over the ceiling is counted apart from the source files that
    /// were too large to compare, and the database says which file it was:
    /// a run without build settings is a different report from a run whose
    /// sources were all skipped, and one number for both tells neither.
    #[test]
    fn oversized_metadata_is_counted_apart_from_oversized_sources() {
        let (_guard, root) = fixture();
        fs::write(root.join("Cargo.toml"), "x".repeat(4096)).unwrap();
        fs::write(root.join("compile_commands.json"), "[{}]".repeat(1024)).unwrap();
        let config = DiscoveryConfig {
            max_file_bytes: 1024,
            ..DiscoveryConfig::default()
        };

        let report = discover(&root, &config).unwrap();

        assert!(
            report.packages.is_empty(),
            "packages: {:?}",
            report.packages
        );
        assert!(report.compile_commands.is_none());
        assert_eq!(
            report
                .compile_commands_error
                .as_ref()
                .map(|diagnostic| diagnostic.message.as_str()),
            Some("compile_commands.json is 4096 bytes, exceeding the 1024-byte limit"),
            "an automatically discovered database reports the same failure an explicit one does"
        );
        assert_eq!(report.skipped.oversized_metadata, 2);
        assert_eq!(
            report.skipped.too_large, 0,
            "metadata does not enter the count of sources left out of the comparison"
        );
    }

    #[test]
    fn an_oversized_explicit_compilation_database_is_reported_without_reading_it() {
        let (_guard, root) = fixture();
        let database = root.join("commands.json");
        fs::write(&database, "[{}]".repeat(1024)).unwrap();
        let config = DiscoveryConfig {
            max_file_bytes: 1024,
            compile_commands: Some(PathBuf::from("commands.json")),
            ..DiscoveryConfig::default()
        };

        let report = discover(&root, &config).unwrap();

        assert!(report.compile_commands.is_none());
        assert_eq!(
            report.skipped.too_large, 0,
            "metadata does not enter the count of sources left out of the comparison"
        );
        assert_eq!(
            report
                .compile_commands_error
                .as_ref()
                .map(|diagnostic| diagnostic.message.as_str()),
            Some("compile_commands.json is 4096 bytes, exceeding the 1024-byte limit")
        );
    }

    /// A database that names a device rather than a file is refused before a
    /// byte is read: `/dev/zero` would otherwise be read until memory ran out.
    #[cfg(unix)]
    #[test]
    fn a_compilation_database_that_is_not_a_regular_file_is_refused() {
        let (_guard, root) = fixture();
        std::os::unix::fs::symlink("/dev/zero", root.join("commands.json")).unwrap();
        let config = DiscoveryConfig {
            compile_commands: Some(PathBuf::from("commands.json")),
            ..DiscoveryConfig::default()
        };

        let report = discover(&root, &config).unwrap();

        assert!(report.compile_commands.is_none());
        let message = report
            .compile_commands_error
            .map(|diagnostic| diagnostic.message)
            .unwrap_or_default();
        assert!(message.contains("not a regular file"), "{message}");
    }

    /// The selected database keeps the path it was read from, which is what
    /// a compiler helper is handed.
    #[test]
    fn the_selected_compilation_database_keeps_its_path() {
        let (_guard, root) = fixture();
        fs::write(root.join("commands.json"), "[]").unwrap();
        let config = DiscoveryConfig {
            compile_commands: Some(PathBuf::from("commands.json")),
            ..DiscoveryConfig::default()
        };

        let report = discover(&root, &config).unwrap();

        assert_eq!(
            report
                .compile_commands
                .map(|database| database.path.canonicalize().unwrap()),
            Some(root.join("commands.json").canonicalize().unwrap())
        );
    }

    /// `CMake` commonly leaves its database in an ignored build directory and
    /// exposes it through this root-level symlink for editor tooling. The
    /// ignored directory is out of the walk's reach in a real repository, so
    /// the link is the only way the database is reachable at all.
    #[cfg(unix)]
    #[test]
    fn discovers_a_root_compilation_database_symlink_into_an_ignored_build_directory() {
        let (_guard, root) = fixture();
        fs::create_dir_all(root.join(".git")).unwrap();
        let build = root.join("build");
        fs::create_dir_all(&build).unwrap();
        fs::write(root.join(".gitignore"), "build/\n").unwrap();
        fs::write(
            build.join("compile_commands.json"),
            r#"[{"directory":"/work","file":"/work/src/main.cpp","arguments":["clang++","-c","/work/src/main.cpp"]}]"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "build/compile_commands.json",
            root.join("compile_commands.json"),
        )
        .unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(
            report.compile_commands.as_ref().map(|db| db.entries.len()),
            Some(1)
        );
        assert!(report.compile_commands_error.is_none());
        assert_eq!(
            report.skipped.symlinks, 0,
            "the database is classified by its role, not counted as a link left alone"
        );
    }

    #[test]
    fn an_explicit_compilation_database_overrides_automatic_discovery() {
        let (_guard, root) = fixture();
        fs::write(
            root.join("compile_commands.json"),
            r#"[{"directory":"/work","file":"/work/automatic.cpp"}]"#,
        )
        .unwrap();
        let explicit = root.join("build/commands.json");
        fs::create_dir_all(explicit.parent().unwrap()).unwrap();
        fs::write(
            &explicit,
            r#"[{"directory":"/work","file":"/work/explicit.cpp"}]"#,
        )
        .unwrap();
        let config = DiscoveryConfig {
            compile_commands: Some(PathBuf::from("build/commands.json")),
            ..DiscoveryConfig::default()
        };

        let report = discover(&root, &config).unwrap();
        assert_eq!(
            report
                .compile_commands
                .as_ref()
                .and_then(|db| db.entries.first())
                .map(|entry| entry.file.as_path()),
            Some(Path::new("/work/explicit.cpp"))
        );
    }

    #[test]
    fn automatic_compilation_database_selection_is_shallow_then_lexical() {
        let root = Path::new("/work");
        let selected = select_compile_commands(
            root,
            vec![
                root.join("z/compile_commands.json"),
                root.join("a/compile_commands.json"),
                root.join("nested/a/compile_commands.json"),
            ],
        );
        assert_eq!(selected, Some(root.join("a/compile_commands.json")));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_counted_without_reading_or_following_them() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        let target = root.join("src/lib.rs");
        symlink(&target, root.join("src/linked.rs")).unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.skipped.symlinks, 1);
        assert_eq!(report.skipped.symlink_files, 1);
        assert_eq!(report.skipped.symlink_directories, 0);
        assert_eq!(report.skipped.total(), 1);
        assert!(
            report
                .units
                .iter()
                .all(|unit| unit.relative_path != Path::new("src/linked.rs"))
        );
    }

    /// A link with nothing at the end of it names neither a file nor a
    /// directory, and reporting it as a file would claim a source the tree does
    /// not have.
    #[cfg(unix)]
    #[test]
    fn a_link_that_resolves_to_nothing_is_counted_as_neither_file_nor_directory() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        symlink(root.join("src/absent.rs"), root.join("src/dangling.rs")).unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.skipped.symlinks, 1);
        assert_eq!(report.skipped.symlink_unresolved, 1);
        assert_eq!(report.skipped.symlink_files, 0);
        assert_eq!(report.skipped.symlink_directories, 0);
        assert_eq!(report.skipped.unreadable, 0, "nothing tried to read it");
        assert!(
            report
                .units
                .iter()
                .all(|unit| unit.relative_path != Path::new("src/dangling.rs"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn untracked_link_directories_are_counted_separately_from_linked_files() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        symlink(root.join("src"), root.join("linked-src")).unwrap();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.skipped.symlinks, 1);
        assert_eq!(report.skipped.symlink_files, 0);
        assert_eq!(report.skipped.symlink_directories, 1);
    }

    #[cfg(unix)]
    #[test]
    fn every_walked_source_is_accounted_for_by_one_discovery_outcome() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        fs::write(root.join("src/util.c"), "int value(void) { return 1; }\n").unwrap();
        fs::write(
            root.join("src/generated.rs"),
            "// @generated\nfn generated() {}\n",
        )
        .unwrap();
        fs::write(root.join("src/binary.rs"), b"fn binary() {}\0").unwrap();
        symlink(root.join("src/lib.rs"), root.join("src/linked.rs")).unwrap();
        let report = discover(
            &root,
            &DiscoveryConfig {
                languages: LanguageSelection {
                    rust: true,
                    c: false,
                    cpp: false,
                },
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();
        let accounted = report.units.len()
            + report.suppressed_generated.len()
            + usize::try_from(
                report.skipped.language_excluded + report.skipped.binary + report.skipped.symlinks,
            )
            .unwrap();
        assert_eq!(accounted, 6, "every walked source reached one outcome");
    }

    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::disallowed_types,
        reason = "building the fixture needs mkfifo; the walk under test spawns nothing"
    )]
    fn a_source_path_that_is_not_a_regular_file_is_counted_rather_than_dropped() {
        use std::os::unix::net::UnixListener;

        let (_guard, root) = fixture();
        let fifo = root.join("src/piped.rs");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs on a unix host");
        assert!(status.success(), "mkfifo failed for {}", fifo.display());
        let socket = UnixListener::bind(root.join("src/bound.rs")).unwrap();
        // A special file with no source extension stays as uninteresting as a
        // regular file with none.
        let ignored = UnixListener::bind(root.join("src/notes.txt")).unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();

        let paths: Vec<_> = report
            .units
            .iter()
            .map(|unit| unit.relative_path.as_path())
            .collect();
        assert_eq!(
            paths,
            vec![Path::new("src/lib.rs"), Path::new("src/main.rs")]
        );
        assert_eq!(
            report.skipped.unreadable, 2,
            "the fifo and the socket are both accounted for: {:?}",
            report.skipped
        );
        assert_eq!(report.skipped.walk_errors, 0, "neither is a walk error");
        assert_eq!(
            report.skipped.total(),
            2,
            "and both are visible in the total: {:?}",
            report.skipped
        );
        drop(socket);
        drop(ignored);
    }

    #[cfg(unix)]
    #[test]
    fn every_walked_entry_reaches_exactly_one_outcome_including_special_files() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let (_guard, root) = fixture();
        fs::write(root.join("src/util.c"), "int value(void) { return 1; }\n").unwrap();
        fs::write(
            root.join("src/generated.rs"),
            "// @generated\nfn generated() {}\n",
        )
        .unwrap();
        fs::write(root.join("src/binary.rs"), b"fn binary() {}\0").unwrap();
        symlink(root.join("src/lib.rs"), root.join("src/linked.rs")).unwrap();
        let socket = UnixListener::bind(root.join("src/bound.rs")).unwrap();

        let report = discover(
            &root,
            &DiscoveryConfig {
                languages: LanguageSelection {
                    rust: true,
                    c: false,
                    cpp: false,
                },
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();

        let accounted = report.units.len()
            + report.suppressed_generated.len()
            + usize::try_from(report.skipped.total()).unwrap();
        assert_eq!(
            accounted, 7,
            "every walked source reached one outcome: {:?}",
            report.skipped
        );
        drop(socket);
    }

    #[cfg(unix)]
    #[test]
    fn following_links_includes_a_linked_source_without_losing_the_target() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        let target = root.join("src/lib.rs");
        symlink(&target, root.join("src/linked.rs")).unwrap();
        let report = discover(
            &root,
            &DiscoveryConfig {
                follow_links: true,
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();
        let paths: Vec<_> = report
            .units
            .iter()
            .map(|unit| unit.relative_path.as_path())
            .collect();
        assert!(paths.contains(&Path::new("src/lib.rs")));
        assert!(paths.contains(&Path::new("src/linked.rs")));
        assert_eq!(report.skipped.symlinks, 0);
    }

    #[cfg(unix)]
    #[test]
    fn following_a_directory_cycle_terminates_and_accounts_for_the_walk_error() {
        use std::os::unix::fs::symlink;

        let (_guard, root) = fixture();
        symlink(&root, root.join("src/cycle")).unwrap();
        let report = discover(
            &root,
            &DiscoveryConfig {
                follow_links: true,
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();
        assert!(
            report.skipped.walk_errors > 0,
            "the walker must report a detected symlink cycle"
        );
        assert!(
            report
                .units
                .iter()
                .any(|unit| unit.relative_path == Path::new("src/lib.rs"))
        );
    }

    /// An unpacked archive, a shallow checkout or a vendored copy carries the
    /// ignore files without the repository around them. The generated trees
    /// they describe are the same either way, and walking them would fill a
    /// report with machine output while looking like a run that was asked to.
    #[test]
    fn ignore_files_are_honoured_in_a_tree_that_is_not_a_repository() {
        let (_guard, root) = fixture();
        fs::write(root.join(".gitignore"), "target/\n").unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("target/built.rs"), "pub fn built() {}\n").unwrap();
        assert!(!root.join(".git").exists(), "no repository in this tree");

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert!(
            report
                .units
                .iter()
                .all(|unit| unit.relative_path != Path::new("target/built.rs"))
        );

        // The same file with the ignore rules switched off, so what excluded it
        // above was the ignore file rather than anything else about the path.
        let unfiltered = discover(
            &root,
            &DiscoveryConfig {
                respect_gitignore: false,
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();
        assert!(
            unfiltered
                .units
                .iter()
                .any(|unit| unit.relative_path == Path::new("target/built.rs"))
        );
    }

    #[test]
    fn no_ignore_includes_dot_paths() {
        let (_guard, root) = fixture();
        fs::create_dir_all(root.join(".generated")).unwrap();
        fs::write(root.join(".generated/extra.rs"), "pub fn extra() {}\n").unwrap();

        let default = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert!(
            default
                .units
                .iter()
                .all(|unit| unit.relative_path != Path::new(".generated/extra.rs"))
        );

        let report = discover(
            &root,
            &DiscoveryConfig {
                respect_gitignore: false,
                ..DiscoveryConfig::default()
            },
        )
        .unwrap();
        assert!(
            report
                .units
                .iter()
                .any(|unit| unit.relative_path == Path::new(".generated/extra.rs"))
        );
    }

    #[test]
    fn language_selection_excludes_disabled_languages() {
        let (_guard, root) = fixture();
        fs::write(root.join("src/util.c"), "int a(void){return 0;}\n").unwrap();
        let config = DiscoveryConfig {
            languages: LanguageSelection {
                rust: true,
                c: false,
                cpp: false,
            },
            ..DiscoveryConfig::default()
        };
        let report = discover(&root, &config).unwrap();
        assert!(report.units.iter().all(|u| u.language == Language::Rust));
        assert_eq!(report.skipped.language_excluded, 1);
    }

    /// A tree holding `names`, each an empty-but-valid source file.
    fn tree_of(names: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        for name in names {
            fs::write(root.join(name), "int a(void){return 0;}\n").unwrap();
        }
        (dir, root)
    }

    /// The language discovery settled on for `name` in a tree of `names`.
    fn language_of(names: &[&str], name: &str) -> Language {
        let (_guard, root) = tree_of(names);
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        report
            .units
            .iter()
            .find(|unit| unit.relative_path == Path::new(name))
            .unwrap_or_else(|| panic!("{name} was not discovered"))
            .language
    }

    #[test]
    fn a_bare_header_follows_the_language_the_tree_is_written_in() {
        assert_eq!(
            language_of(&["a.cpp", "b.cpp", "x.h"], "x.h"),
            Language::Cpp
        );
        assert_eq!(language_of(&["a.c", "b.c", "x.h"], "x.h"), Language::C);
    }

    #[test]
    fn a_cpp_only_spelling_after_a_long_header_preamble_settles_the_dialect() {
        let (_guard, root) = tree_of(&["only.h"]);
        let preamble = "license line\n".repeat(HEAD_BYTES);
        fs::write(
            root.join("only.h"),
            format!("/* {preamble} */\nnamespace audit {{ struct Entry {{}}; }}\n"),
        )
        .unwrap();

        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.header_language, Language::Cpp);
        assert_eq!(report.build_variant.headers, Some(Language::Cpp));
    }

    #[test]
    fn adding_a_cpp_file_to_a_headerless_tree_keeps_the_build_variant() {
        let (_guard, root) = tree_of(&["a.c"]);
        let before = discover(&root, &DiscoveryConfig::default()).unwrap();
        for name in ["b.cpp", "c.cpp"] {
            fs::write(root.join(name), "int b(void){return 0;}\n").unwrap();
        }
        let after = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(
            before.build_variant.canonical(),
            after.build_variant.canonical()
        );
        for policy in [HeaderPolicy::C, HeaderPolicy::Cpp, HeaderPolicy::Detect] {
            let config = DiscoveryConfig {
                header_policy: policy,
                ..DiscoveryConfig::default()
            };
            let report = discover(&root, &config).unwrap();
            assert_eq!(report.header_language, Language::C, "{policy:?}");
        }
    }

    #[test]
    fn the_settled_header_language_is_reported_and_carried_by_the_variant() {
        let (_guard, root) = tree_of(&["a.cpp", "x.h"]);
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.header_language, Language::Cpp);
        assert_eq!(report.build_variant.headers, Some(Language::Cpp));
    }

    #[test]
    fn an_explicit_header_policy_overrides_what_the_tree_suggests() {
        let (_guard, root) = tree_of(&["a.cpp", "b.cpp", "x.h"]);
        let config = DiscoveryConfig {
            header_policy: HeaderPolicy::C,
            ..DiscoveryConfig::default()
        };
        let report = discover(&root, &config).unwrap();
        let header = report
            .units
            .iter()
            .find(|unit| unit.relative_path == Path::new("x.h"))
            .unwrap();
        assert_eq!(
            header.language,
            Language::C,
            "the policy decided, not the tree"
        );
        // What the run reports and attributes its results to is the grammar it
        // used, not the one it would have chosen unaided.
        assert_eq!(report.header_language, Language::C);
        assert_eq!(report.build_variant.headers, Some(Language::C));
    }

    #[test]
    fn a_header_settled_into_a_disabled_language_is_left_out() {
        // The walk keeps a `.h` while either C or C++ is enabled, because it
        // does not yet know which it is. Once settled, the selection applies.
        let (_guard, root) = tree_of(&["a.cpp", "b.cpp", "x.h", "plain.c"]);
        let config = DiscoveryConfig {
            languages: LanguageSelection {
                rust: true,
                c: true,
                cpp: false,
            },
            ..DiscoveryConfig::default()
        };
        let report = discover(&root, &config).unwrap();
        let paths: Vec<&Path> = report
            .units
            .iter()
            .map(|unit| unit.relative_path.as_path())
            .collect();
        assert_eq!(
            paths,
            vec![Path::new("plain.c")],
            "the header settled on C++, which this run does not analyse"
        );
        assert_eq!(report.skipped.language_excluded, 3);
    }

    #[test]
    fn every_unit_shares_the_fast_build_variant() {
        let (_guard, root) = fixture();
        let report = discover(&root, &DiscoveryConfig::default()).unwrap();
        assert_eq!(report.build_variant.mode, AnalysisMode::Fast);
        assert_eq!(
            report.build_variant.normalization_version,
            NORMALIZATION_VERSION
        );
    }

    #[test]
    fn missing_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert!(matches!(
            discover(&missing, &DiscoveryConfig::default()),
            Err(DiscoveryError::Root { .. })
        ));
    }

    /// A file is not a tree to discover: walking it would yield the file itself
    /// under an empty relative path.
    #[test]
    fn a_file_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lib.rs");
        fs::write(&file, "fn main() {}\n").unwrap();
        let result = discover(&file, &DiscoveryConfig::default());
        assert!(
            matches!(
                &result,
                Err(DiscoveryError::Root { source, .. })
                    if source.kind() == std::io::ErrorKind::NotADirectory
            ),
            "{result:?}"
        );
    }
}
