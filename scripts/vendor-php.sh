#!/usr/bin/env bash
# Copies the PHP SDK, and the post-quantum library it uses on PHP 8.1+, into a plugin or app that ships its own code
# (WordPress plugins cannot run composer): bash vendor-php.sh <dest-dir>. Each SDK file starts with its source's sha256.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:?dest dir}"
(cd "$root/php" && [ -d vendor/paragonie/pqcrypto_compat ] || composer install -q --no-interaction)
mkdir -p "$dest/pq"
for f in Canon.php Crypto.php Server.php Client.php Sig.php; do
  sum=$(shasum -a 256 "$root/php/src/$f" | cut -d' ' -f1)
  { echo "<?php"; echo "// Vendored from github.com/sefiddev/open-action-protocol php/src/$f, sha256 $sum. Do not edit here."; tail -n +2 "$root/php/src/$f"; } > "$dest/$f"
done
rm -rf "$dest/pq/src"
cp -R "$root/php/vendor/paragonie/pqcrypto_compat/src" "$dest/pq/src"
cp "$root/php/vendor/paragonie/pqcrypto_compat/LICENSE" "$dest/pq/LICENSE" 2>/dev/null || true
v=$(cd "$root/php" && composer show paragonie/pqcrypto_compat 2>/dev/null | awk '/^versions/{print $NF}')
echo "paragonie/pqcrypto_compat $v (ISC), only its src/; loaded on PHP 8.1+ by the plugin's own autoloader" > "$dest/pq/VERSION"
echo "vendored the PHP SDK and pqcrypto_compat $v into $dest"
