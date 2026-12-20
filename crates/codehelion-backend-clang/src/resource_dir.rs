//! Where the loaded libclang keeps Clang's built-in headers.
//!
//! Some distributions build libclang with a relative resource directory
//! (`../lib/clang/<major>`) and no installed directory to resolve it against,
//! so libclang resolves it against the working directory it is handed — the
//! project's build directory — and finds no `stddef.h`. The clang driver
//! resolves the same relative path against its own executable; this does the
//! same against the library's own location, and only for a directory that
//! matches the library's major version and holds the headers.

use std::path::{Path, PathBuf};

/// The built-in header directory beside `library`, for the libclang whose
/// version string is `version`, or `None` to leave libclang's own default.
///
/// The returned path is absolute and valid UTF-8, so it can be handed to
/// libclang as an argument unchanged.
pub(crate) fn resource_dir(library: &Path, version: &str) -> Option<PathBuf> {
    let library = library.canonicalize().ok()?;
    let directory = library.parent()?;
    let major = major_version(version)?;
    [
        directory.join("..").join("lib").join("clang").join(major),
        directory.join("clang").join(major),
    ]
    .into_iter()
    .filter(|candidate| candidate.join("include").join("stddef.h").is_file())
    .find_map(|candidate| candidate.canonicalize().ok())
    .filter(|found| found.to_str().is_some())
}

/// The major version in `clang version 21.1.8 (...)` and its vendor spellings.
fn major_version(version: &str) -> Option<&str> {
    let mut words = version.split_whitespace();
    words.find(|word| *word == "version")?;
    let major = words.next()?.split('.').next()?;
    (!major.is_empty() && major.bytes().all(|byte| byte.is_ascii_digit())).then_some(major)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;

    const VERSION: &str = "clang version 21.1.8 (Red Hat, Inc. 21.1.8-1.el10)";

    /// A file at `relative` under `root`, with its parent directories.
    fn touch(root: &Path, relative: &str) -> PathBuf {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"").unwrap();
        path
    }

    fn canonical(root: &Path, relative: &str) -> PathBuf {
        root.join(relative).canonicalize().unwrap()
    }

    #[test]
    fn a_library_in_lib64_finds_the_headers_under_lib() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib64/libclang.so.21.1");
        touch(root.path(), "usr/lib/clang/21/include/stddef.h");

        assert_eq!(
            resource_dir(&library, VERSION),
            Some(canonical(root.path(), "usr/lib/clang/21"))
        );
    }

    #[test]
    fn a_versioned_llvm_prefix_finds_the_headers_beside_the_library() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib/llvm-18/lib/libclang.so");
        touch(root.path(), "usr/lib/llvm-18/lib/clang/18/include/stddef.h");

        assert_eq!(
            resource_dir(&library, "Ubuntu clang version 18.1.3 (1ubuntu1)"),
            Some(canonical(root.path(), "usr/lib/llvm-18/lib/clang/18"))
        );
    }

    #[test]
    fn a_library_directory_holding_clang_finds_the_headers_there() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "toolchain/libdir/libclang.dylib");
        touch(root.path(), "toolchain/libdir/clang/17/include/stddef.h");

        assert_eq!(
            resource_dir(&library, "Apple clang version 17.0.0 (clang-1700.0.13.5)"),
            Some(canonical(root.path(), "toolchain/libdir/clang/17"))
        );
    }

    /// The driver's rule, relative to the library's directory, is tried first.
    #[test]
    fn the_sibling_lib_directory_is_preferred_over_one_beside_the_library() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib64/libclang.so.21.1");
        touch(root.path(), "usr/lib/clang/21/include/stddef.h");
        touch(root.path(), "usr/lib64/clang/21/include/stddef.h");

        assert_eq!(
            resource_dir(&library, VERSION),
            Some(canonical(root.path(), "usr/lib/clang/21"))
        );
    }

    /// The headers of another release are written for another frontend.
    #[test]
    fn headers_of_another_major_version_are_not_used() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib64/libclang.so.21.1");
        touch(root.path(), "usr/lib/clang/22/include/stddef.h");

        assert_eq!(resource_dir(&library, VERSION), None);
    }

    #[test]
    fn a_directory_without_the_headers_is_not_used() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib64/libclang.so.21.1");
        touch(root.path(), "usr/lib/clang/21/include/stdint.h");

        assert_eq!(resource_dir(&library, VERSION), None);
    }

    #[test]
    fn an_unreadable_version_leaves_the_default() {
        let root = tempfile::tempdir().unwrap();
        let library = touch(root.path(), "usr/lib64/libclang.so.21.1");
        touch(root.path(), "usr/lib/clang/21/include/stddef.h");

        for version in ["", "clang", "clang version", "clang version x.1.8"] {
            assert_eq!(resource_dir(&library, version), None, "{version}");
        }
    }

    #[test]
    fn the_major_version_is_read_from_each_spelling() {
        assert_eq!(major_version(VERSION), Some("21"));
        assert_eq!(
            major_version("Apple clang version 17.0.0 (clang-1700.0.13.5)"),
            Some("17")
        );
    }
}
