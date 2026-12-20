#!/bin/sh
# Build every publishable crate from its own package, the way a dependent will.
#
# `cargo package` verifies a crate against the packaged copies of its workspace
# siblings rather than against the working tree, which is the whole point: it
# is the only build that reads a crate as a package.
#
# Those copies are addressed by name and version, and the version stays the
# same between releases. Cargo caches the extracted sources under that
# name in the shared cargo home and the objects built from them under it in a
# target directory — and since the timestamps inside a `.crate` are
# normalised, repacking the same version with different contents leaves both
# looking untouched. A second run then reports on the first run's code, in
# whichever direction is wrong: a removal that should fail passes, an addition
# that should pass fails.
#
# So this crate's own entries are dropped before every run. Third-party
# dependencies are left alone — they are addressed by a version that does move
# when their contents do, and rebuilding them each time would cost minutes for
# nothing. The build is kept out of the workspace's own target directory for
# the same reason in reverse: these objects are built from packaged sources
# and are not the ones a test run should pick up.
set -eu

cargo_cmd=${CARGO:-cargo}
verify_dir="${CARGO_TARGET_DIR:-target}/packaging"

# Cargo is asked where its registry sources are: a toolchain manager can give
# cargo a home this shell never sees. With no registry path, nothing has been
# extracted yet and there is nothing stale to drop.
metadata=$("$cargo_cmd" metadata --format-version 1 --locked)
registry_roots=$(printf '%s\n' "$metadata" |
    grep -o '"manifest_path":"[^"]*/registry/src/[^"]*"' |
    sed 's#^"manifest_path":"\(.*/registry/src\)/.*$#\1#' |
    sort -u)
printf '%s\n' "$registry_roots" | while IFS= read -r registry_src; do
    if [ -n "$registry_src" ] && [ -d "$registry_src" ]; then
        find "$registry_src" -maxdepth 2 -type d -name 'codehelion*' \
            -exec rm -rf {} +
    fi
done
rm -rf "$verify_dir/package"
if [ -d "$verify_dir" ]; then
    find "$verify_dir" -maxdepth 3 -name '*codehelion*' -exec rm -rf {} +
fi

# Uncommitted work is packaged as it stands: the question is whether the tree
# in front of you can be published, and refusing to answer until the change is
# committed asks it too late.
CARGO_TARGET_DIR="$verify_dir" exec "$cargo_cmd" \
    package --workspace --locked --allow-dirty "$@"
