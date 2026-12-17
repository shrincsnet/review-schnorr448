#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KOTLIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$KOTLIN_DIR/.." && pwd)"

GROUP_ID="${MAVEN_GROUP:-org.lnpbp}"
ARTIFACT_ID="schnorr448"
VERSION="${MAVEN_VERSION:-0.1.0}"
KOTLIN_STDLIB_VERSION="${KOTLIN_STDLIB_VERSION:-2.1.20}"
OUT_DIR="$KOTLIN_DIR/dist"
ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${SCHNORR448_ZIG_OPTIMIZE:-ReleaseFast}"
GPG_SIGN="${GPG_SIGN:-0}"
GPG_KEY="${GPG_KEY:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --group)
            GROUP_ID="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out|-o)
            OUT_DIR="$2"
            shift 2
            ;;
        --sign)
            GPG_SIGN="1"
            shift
            ;;
        --gpg-key)
            GPG_SIGN="1"
            GPG_KEY="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Usage: $0 [--group <groupId>] [--version <semver>] [--out <dir>] [--sign] [--gpg-key <keyId>]" >&2
            exit 1
            ;;
    esac
done

java_major_version() {
    local java_bin="$1"
    "$java_bin" -version 2>&1 | awk -F '[\".-]' '/version/ { print $2; exit }'
}

detect_java_home() {
    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
        local ver
        ver="$(java_major_version "$JAVA_HOME/bin/java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            echo "$JAVA_HOME"
            return 0
        fi
    fi

    local candidates=(
        "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
        "/Applications/Android Studio Preview.app/Contents/jbr/Contents/Home"
    )
    if command -v /usr/libexec/java_home >/dev/null 2>&1; then
        local mac_jh
        mac_jh="$(/usr/libexec/java_home -v 22+ 2>/dev/null || true)"
        if [[ -n "$mac_jh" ]]; then
            candidates=("$mac_jh" "${candidates[@]}")
        fi
    fi
    if command -v java >/dev/null 2>&1; then
        local path_java
        path_java="$(command -v java)"
        local ver
        ver="$(java_major_version "$path_java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            local resolved_home
            resolved_home="$("$path_java" -XshowSettings:properties -version 2>&1 | awk -F ' = ' '/java.home/ { print $2; exit }')"
            if [[ -n "$resolved_home" && -x "$resolved_home/bin/java" ]]; then
                echo "$resolved_home"
                return 0
            fi
        fi
    fi

    for cand in "${candidates[@]}"; do
        if [[ -x "$cand/bin/java" ]]; then
            local ver
            ver="$(java_major_version "$cand/bin/java" || echo 0)"
            if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
                echo "$cand"
                return 0
            fi
        fi
    done

    echo "ERROR: OpenJDK 22+ is required." >&2
    exit 1
}

detect_kotlinc() {
    if [[ -n "${KOTLINC:-}" && -x "$KOTLINC" ]]; then
        echo "$KOTLINC"
        return 0
    fi
    if command -v kotlinc >/dev/null 2>&1; then
        command -v kotlinc
        return 0
    fi
    local candidates=(
        "/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/Android Studio Preview.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/IntelliJ IDEA.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/IntelliJ IDEA CE.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
    )
    for cand in "${candidates[@]}"; do
        if [[ -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done

    echo "ERROR: kotlinc not found on PATH or standard IDE installation paths." >&2
    exit 1
}

JAVA_HOME="$(detect_java_home)"
export JAVA_HOME
JAR_BIN="$JAVA_HOME/bin/jar"
KOTLINC_BIN="$(detect_kotlinc)"

PROTO_SRC="$REPO_ROOT/src"
DECAF_ROOT="$REPO_ROOT/deps/decaf448.zig"
if [[ ! -f "$PROTO_SRC/c_api.zig" || ! -f "$DECAF_ROOT/src/c_api.zig" ]]; then
    echo "ERROR: Missing Zig sources under $REPO_ROOT (run 'git submodule update --init --recursive')." >&2
    exit 1
fi

BASE_TMP="${JUNIE_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p "$BASE_TMP"
WORK_DIR="$(mktemp -d "${BASE_TMP%/}/schnorr448-maven-pkg.XXXXXX")"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

export ZIG_LOCAL_CACHE_DIR="$WORK_DIR/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="$WORK_DIR/zig-global-cache"
mkdir -p "$ZIG_LOCAL_CACHE_DIR" "$ZIG_GLOBAL_CACHE_DIR"

CLASSES_DIR="$WORK_DIR/classes"
SOURCES_STAGE="$WORK_DIR/sources"
JAVADOC_STAGE="$WORK_DIR/javadoc"
mkdir -p "$CLASSES_DIR/META-INF" "$SOURCES_STAGE/META-INF" "$JAVADOC_STAGE/META-INF"

cp "$REPO_ROOT/LICENSE" "$CLASSES_DIR/META-INF/LICENSE"
cp "$REPO_ROOT/LICENSE" "$SOURCES_STAGE/META-INF/LICENSE"
cp "$REPO_ROOT/LICENSE" "$JAVADOC_STAGE/META-INF/LICENSE"

# Cross-compile embedded freestanding shared libraries for all 6 major 64-bit JVM platforms.
TARGETS=(
    "macos-aarch64|aarch64-macos.14.0|libdecaf448.dylib|libschnorr448.dylib|1"
    "macos-x86_64|x86_64-macos.14.0|libdecaf448.dylib|libschnorr448.dylib|1"
    "linux-x86_64|x86_64-linux-gnu|libdecaf448.so|libschnorr448.so|1"
    "linux-aarch64|aarch64-linux-gnu|libdecaf448.so|libschnorr448.so|1"
    "windows-x86_64|x86_64-windows-gnu|decaf448.dll|schnorr448.dll|0"
    "windows-aarch64|aarch64-windows-gnu|decaf448.dll|schnorr448.dll|0"
)

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r pdir ztarget decaf_name proto_name use_pic <<< "$entry"
    echo "Cross-compiling native JVM resources: $pdir ($ztarget)..."
    res_dir="$CLASSES_DIR/org/lnpbp/schnorr448/native/$pdir"
    mkdir -p "$res_dir"

    pic_flag=()
    if [[ "$use_pic" == "1" ]]; then
        pic_flag=(-fPIC)
    fi

    "$ZIG_BIN" build-lib -dynamic "-O$OPTIMIZE" -fstrip ${pic_flag[@]+"${pic_flag[@]}"} \
        -target "$ztarget" \
        "-femit-bin=$res_dir/$decaf_name" \
        "-Mroot=$DECAF_ROOT/src/c_api.zig"

    "$ZIG_BIN" build-lib -dynamic "-O$OPTIMIZE" -fstrip ${pic_flag[@]+"${pic_flag[@]}"} \
        -target "$ztarget" \
        "-femit-bin=$res_dir/$proto_name" \
        --dep decaf448 \
        "-Mroot=$PROTO_SRC/c_api.zig" \
        "-Mdecaf448=$DECAF_ROOT/src/root.zig"
done

echo "Compiling Kotlin classes ($GROUP_ID:$ARTIFACT_ID:$VERSION)..."
"$KOTLINC_BIN" -Werror -jvm-target 22 -module-name "$ARTIFACT_ID" \
    "$KOTLIN_DIR"/src/main/kotlin/org/lnpbp/schnorr448/*.kt \
    -d "$CLASSES_DIR"

mkdir -p "$SOURCES_STAGE/org/lnpbp/schnorr448"
cp "$KOTLIN_DIR"/src/main/kotlin/org/lnpbp/schnorr448/*.kt "$SOURCES_STAGE/org/lnpbp/schnorr448/"

cat > "$JAVADOC_STAGE/index.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>$GROUP_ID:$ARTIFACT_ID $VERSION API Documentation</title>
</head>
<body>
  <h1>$ARTIFACT_ID ($GROUP_ID:$ARTIFACT_ID:$VERSION)</h1>
  <p>Hedged deterministic SHA-256 Schnorr signatures, HMAC-SHA256 BIP-32 derivation, and MuSig2* (BIP-0327) multi-signatures over Decaf448 (RFC 9496) for Kotlin/JVM (Java 22+ Project Panama FFM).</p>
  <p>Source &amp; KDoc documentation: <a href="https://github.com/BP-WG/schnorr448/tree/master/kotlin">https://github.com/BP-WG/schnorr448/tree/master/kotlin</a></p>
</body>
</html>
EOF

rm -rf "$OUT_DIR"
GROUP_PATH="$(printf '%s' "$GROUP_ID" | tr '.' '/')"
MAVEN_STAGE="$OUT_DIR/staging/$GROUP_PATH/$ARTIFACT_ID/$VERSION"
mkdir -p "$MAVEN_STAGE"

BASE_NAME="$ARTIFACT_ID-$VERSION"
MAIN_JAR="$MAVEN_STAGE/$BASE_NAME.jar"
SOURCES_JAR="$MAVEN_STAGE/$BASE_NAME-sources.jar"
JAVADOC_JAR="$MAVEN_STAGE/$BASE_NAME-javadoc.jar"
POM_FILE="$MAVEN_STAGE/$BASE_NAME.pom"

"$JAR_BIN" --create --file "$MAIN_JAR" -C "$CLASSES_DIR" .
"$JAR_BIN" --create --file "$SOURCES_JAR" -C "$SOURCES_STAGE" .
"$JAR_BIN" --create --file "$JAVADOC_JAR" -C "$JAVADOC_STAGE" .

cat > "$POM_FILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>$GROUP_ID</groupId>
  <artifactId>$ARTIFACT_ID</artifactId>
  <version>$VERSION</version>
  <packaging>jar</packaging>

  <name>$ARTIFACT_ID</name>
  <description>Hedged deterministic SHA-256 Schnorr signatures, HMAC-SHA256 BIP-32 derivation, and MuSig2* (BIP-0327) multi-signatures over Decaf448 (RFC 9496).</description>
  <url>https://github.com/BP-WG/schnorr448</url>

  <licenses>
    <license>
      <name>Apache-2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0.txt</url>
      <distribution>repo</distribution>
    </license>
  </licenses>

  <developers>
    <developer>
      <id>dr-orlovsky</id>
      <name>Dr Maxim Orlovsky</name>
      <email>orlovsky@lnp-bp.org</email>
      <organization>LNP/BP Standards Association</organization>
      <organizationUrl>https://lnp-bp.org</organizationUrl>
    </developer>
  </developers>

  <scm>
    <connection>scm:git:git://github.com/BP-WG/schnorr448.git</connection>
    <developerConnection>scm:git:ssh://git@github.com:BP-WG/schnorr448.git</developerConnection>
    <url>https://github.com/BP-WG/schnorr448</url>
  </scm>

  <dependencies>
    <dependency>
      <groupId>org.jetbrains.kotlin</groupId>
      <artifactId>kotlin-stdlib</artifactId>
      <version>$KOTLIN_STDLIB_VERSION</version>
      <scope>compile</scope>
    </dependency>
  </dependencies>
</project>
EOF

compute_checksums() {
    local file="$1"
    if command -v md5 >/dev/null 2>&1; then
        md5 -q "$file" | tr -d '\n' > "$file.md5"
    else
        md5sum "$file" | awk '{ printf "%s", $1 }' > "$file.md5"
    fi
    shasum -a 1 "$file" | awk '{ printf "%s", $1 }' > "$file.sha1"
    shasum -a 256 "$file" | awk '{ printf "%s", $1 }' > "$file.sha256"
    shasum -a 512 "$file" | awk '{ printf "%s", $1 }' > "$file.sha512"
}

for artifact in "$MAIN_JAR" "$SOURCES_JAR" "$JAVADOC_JAR" "$POM_FILE"; do
    compute_checksums "$artifact"
    if [[ "$GPG_SIGN" == "1" ]]; then
        gpg_args=(--batch --yes --armor --detach-sign)
        if [[ -n "$GPG_KEY" ]]; then
            gpg_args+=(--local-user "$GPG_KEY")
        fi
        gpg "${gpg_args[@]}" "$artifact"
    fi
done

BUNDLE_ZIP="$OUT_DIR/$BASE_NAME-central-bundle.zip"
(
    cd "$OUT_DIR/staging"
    zip -qr "$BUNDLE_ZIP" "$GROUP_PATH"
)

echo "Built Maven Central deployment bundle: $BUNDLE_ZIP"
