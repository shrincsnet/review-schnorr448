#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWIFT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SWIFT_DIR/.." && pwd)"

OUT_DIR="$SWIFT_DIR/dist/schnorr448"
VERSION="0.1.0"
ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${SCHNORR448_ZIG_OPTIMIZE:-ReleaseFast}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out|-o)
            OUT_DIR="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --optimize)
            OPTIMIZE="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Usage: $0 [--out <dir>] [--version <semver>] [--optimize <ReleaseFast|ReleaseSmall|ReleaseSafe>]" >&2
            exit 1
            ;;
    esac
done

PROTO_SRC="$REPO_ROOT/src"
PROTO_INC="$REPO_ROOT/include"
DECAF_ROOT="$REPO_ROOT/deps/decaf448.zig"

if [[ ! -f "$PROTO_SRC/c_api.zig" || ! -f "$DECAF_ROOT/src/c_api.zig" ]]; then
    echo "ERROR: Missing Zig sources under $REPO_ROOT (run 'git submodule update --init --recursive')." >&2
    exit 1
fi

BASE_TMP="${JUNIE_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p "$BASE_TMP"
WORK_DIR="$(mktemp -d "${BASE_TMP%/}/schnorr448-swift-pkg.XXXXXX")"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

export ZIG_LOCAL_CACHE_DIR="$WORK_DIR/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="$WORK_DIR/zig-global-cache"
mkdir -p "$ZIG_LOCAL_CACHE_DIR" "$ZIG_GLOBAL_CACHE_DIR"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

BUNDLE_DIR="$OUT_DIR/Artifacts/_CSchnorr448.artifactbundle"
mkdir -p "$BUNDLE_DIR"

# Variant table: <variant_dir>|<zig_target>|<swift_triple_json_array>
VARIANTS=(
    'macos-arm64|aarch64-macos.14.0|["arm64-apple-macosx"]'
    'macos-x86_64|x86_64-macos.14.0|["x86_64-apple-macosx"]'
    'ios-arm64|aarch64-ios.16.0|["arm64-apple-ios"]'
    'ios-sim-arm64|aarch64-ios.16.0-simulator|["arm64-apple-ios-simulator"]'
    'ios-sim-x86_64|x86_64-ios.16.0-simulator|["x86_64-apple-ios-simulator"]'
    'linux-x86_64-gnu|x86_64-linux-gnu|["x86_64-unknown-linux-gnu"]'
    'linux-aarch64-gnu|aarch64-linux-gnu|["aarch64-unknown-linux-gnu"]'
    'linux-x86_64-musl|x86_64-linux-musl|["x86_64-unknown-linux-musl"]'
    'linux-aarch64-musl|aarch64-linux-musl|["aarch64-unknown-linux-musl"]'
)

VARIANTS_JSON=""

for entry in "${VARIANTS[@]}"; do
    IFS='|' read -r vdir ztarget striples <<< "$entry"
    echo "Building static library variant: $vdir ($ztarget)..."
    mkdir -p "$BUNDLE_DIR/$vdir/include"

    decaf_obj="$WORK_DIR/decaf448-$vdir.o"
    out_archive="$BUNDLE_DIR/$vdir/libcschnorr448.a"

    "$ZIG_BIN" build-obj "-O$OPTIMIZE" -fstrip -fPIC \
        -target "$ztarget" \
        "-femit-bin=$decaf_obj" \
        "-Mroot=$DECAF_ROOT/src/c_api.zig"

    "$ZIG_BIN" build-lib -static "-O$OPTIMIZE" -fstrip -fPIC \
        -target "$ztarget" \
        "-femit-bin=$out_archive" \
        "$decaf_obj" \
        --dep decaf448 \
        "-Mroot=$PROTO_SRC/c_api.zig" \
        "-Mdecaf448=$DECAF_ROOT/src/root.zig"

    cp "$DECAF_ROOT/include/decaf448.h" "$PROTO_INC/schnorr448.h" "$BUNDLE_DIR/$vdir/include/"
    cp "$SWIFT_DIR/Sources/_CSchnorr448/include/module.modulemap" "$BUNDLE_DIR/$vdir/include/module.modulemap"

    if [[ -n "$VARIANTS_JSON" ]]; then
        VARIANTS_JSON+=","$'\n'
    fi
    VARIANTS_JSON+="        {
          \"path\": \"$vdir/libcschnorr448.a\",
          \"supportedTriples\": $striples,
          \"staticLibraryMetadata\": {
            \"headerPaths\": [\"$vdir/include\"],
            \"moduleMapPath\": \"$vdir/include/module.modulemap\"
          }
        }"
done

cat > "$BUNDLE_DIR/info.json" <<EOF
{
  "schemaVersion": "1.0",
  "artifacts": {
    "_CSchnorr448": {
      "version": "$VERSION",
      "type": "staticLibrary",
      "variants": [
$VARIANTS_JSON
      ]
    }
  }
}
EOF

cp "$SWIFT_DIR/Package.swift" "$OUT_DIR/Package.swift"
cp "$SWIFT_DIR/package-metadata.json" "$OUT_DIR/package-metadata.json"
cp "$SWIFT_DIR/README.md" "$OUT_DIR/README.md"
cp "$REPO_ROOT/LICENSE" "$OUT_DIR/LICENSE"

mkdir -p "$OUT_DIR/Sources/Schnorr448" "$OUT_DIR/Tests/Schnorr448Tests/Fixtures"
cp "$SWIFT_DIR"/Sources/Schnorr448/*.swift "$OUT_DIR/Sources/Schnorr448/"
cp "$SWIFT_DIR"/Tests/Schnorr448Tests/*.swift "$OUT_DIR/Tests/Schnorr448Tests/"
cp "$REPO_ROOT/rust/schnorr448/tests/rfc9496.txt" "$OUT_DIR/Tests/Schnorr448Tests/Fixtures/rfc9496.txt"
cp "$REPO_ROOT/tests/profile.txt" "$OUT_DIR/Tests/Schnorr448Tests/Fixtures/profile.txt"

echo "Staged self-contained Swift package 'schnorr448' ($VERSION) at: $OUT_DIR"
