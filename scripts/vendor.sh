#!/usr/bin/env bash
# Copies the TypeScript SDK into a project that cannot depend on it as a package yet (until the public repository is
# published): bash vendor.sh <dest-dir>. Relative ".ts" imports become extensionless (for CommonJS tsc builds), and
# each file starts with the source's sha256, so a hand edit is seen (a check compares them).
set -euo pipefail
src="$(cd "$(dirname "$0")/../ts/src" && pwd)"
dest="${1:?dest dir}"
mkdir -p "$dest"
for f in canon.ts crypto.ts fetch.ts protocol.ts client.ts index.ts; do
  sum=$(shasum -a 256 "$src/$f" | cut -d' ' -f1)
  { echo "// Vendored from github.com/sefiddev/open-action-protocol ts/src/$f, sha256 $sum. Do not edit here;"
    echo "// change the SDK and run scripts/vendor.sh again."
    sed -E 's#(from "\./[a-z-]+)\.ts"#\1"#' "$src/$f"; } > "$dest/$f"
done
echo "vendored 6 files into $dest"
