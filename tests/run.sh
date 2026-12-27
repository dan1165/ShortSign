#!/usr/bin/env bash
# Runs the C signing/extraction core tests under ASan + UBSan on Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

CC="${CC:-cc}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

SRC=Sources/CShortcutSign
SRCS=(
  "$SRC/wrapper.c"
  "$SRC/extract.c"
  "$SRC/identity.c"
  "$SRC/sign.c"
  "$SRC/res.c"
  "$SRC/neo/asn1parse.c"
  "$SRC/neo/libNeoAppleArchive.c"
  "$SRC/neo/libNeoAppleArchive_internal.c"
  "$SRC/neo/neo_aa_header.c"
  "$SRC/neo/neo_aea_archive.c"
  "$SRC/neo/compression/lzfse/src/lzfse_decode.c"
  "$SRC/neo/compression/lzfse/src/lzfse_decode_base.c"
  "$SRC/neo/compression/lzfse/src/lzfse_encode.c"
  "$SRC/neo/compression/lzfse/src/lzfse_encode_base.c"
  "$SRC/neo/compression/lzfse/src/lzfse_fse.c"
  "$SRC/neo/compression/lzfse/src/lzvn_decode_base.c"
  "$SRC/neo/compression/lzfse/src/lzvn_encode_base.c"
  "$SRC/neo/compression/libzbitmap/libzbitmap.c"
)

CFLAGS=(
  -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
  -I"$SRC" -I"$SRC/include" -I"$SRC/neo"
  -I"$SRC/neo/compression/lzfse/src" -I"$SRC/neo/compression/libzbitmap"
  -I"$SRC/openssl"
  -DOPENSSL_API_COMPAT=30400
)

"$CC" "${CFLAGS[@]}" tests/core_test.c "${SRCS[@]}" -lcrypto -lz -o "$WORK/core_test"

export ASAN_OPTIONS="allocator_may_return_null=1:detect_leaks=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

"$WORK/core_test" gen "$WORK/key.bin" "$WORK/leaf.der" "$WORK/root.der"

python3 - "$WORK" <<'PY'
import os
import plistlib
import sys

work = sys.argv[1]
leaf = open(os.path.join(work, "leaf.der"), "rb").read()
root = open(os.path.join(work, "root.der"), "rb").read()
with open(os.path.join(work, "auth.plist"), "wb") as handle:
    plistlib.dump({"SigningCertificateChain": [leaf, root]}, handle, fmt=plistlib.FMT_BINARY)

small = {
    "WFWorkflowName": "Test Shortcut",
    "WFWorkflowActions": [
        {
            "WFWorkflowActionIdentifier": "is.workflow.actions.comment",
            "WFWorkflowActionParameters": {"WFCommentActionText": "hello"},
        }
    ],
}
with open(os.path.join(work, "small.plist"), "wb") as handle:
    plistlib.dump(small, handle, fmt=plistlib.FMT_BINARY)

big_compressible = {
    "WFWorkflowName": "Big Compressible",
    "WFWorkflowActions": [{"payload": "A" * (2 * 1024 * 1024)}],
}
with open(os.path.join(work, "big_compressible.plist"), "wb") as handle:
    plistlib.dump(big_compressible, handle, fmt=plistlib.FMT_BINARY)

big_random = {
    "WFWorkflowName": "Big Random",
    "WFWorkflowActions": [{"payload": os.urandom(2200 * 1024)}],
}
with open(os.path.join(work, "big_random.plist"), "wb") as handle:
    plistlib.dump(big_random, handle, fmt=plistlib.FMT_BINARY)
PY

for name in small big_compressible big_random; do
  "$WORK/core_test" sign "$WORK/key.bin" "$WORK/auth.plist" "$WORK/$name.plist" "$WORK/$name.shortcut"
  "$WORK/core_test" extract "$WORK/$name.shortcut" "$WORK/$name.out"
  cmp "$WORK/$name.plist" "$WORK/$name.out"
  echo "round-trip ok: $name ($(wc -c < "$WORK/$name.shortcut") bytes signed)"
done

"$WORK/core_test" malformed "$WORK/small.shortcut"
echo "all tests passed"
