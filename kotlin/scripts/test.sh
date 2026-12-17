#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KOTLIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$KOTLIN_DIR/.." && pwd)"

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

    echo "ERROR: OpenJDK 22+ is required for java.lang.foreign.* (Project Panama FFM)." >&2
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
JAVA_BIN="$JAVA_HOME/bin/java"

KOTLINC_BIN="$(detect_kotlinc)"
KOTLINC_HOME="$(cd "$(dirname "$KOTLINC_BIN")/.." && pwd)"
KOTLIN_STDLIB_JAR="$KOTLINC_HOME/lib/kotlin-stdlib.jar"
KOTLIN_TEST_JAR="$KOTLINC_HOME/lib/kotlin-test.jar"
KOTLIN_TEST_JUNIT5_JAR="$KOTLINC_HOME/lib/kotlin-test-junit5.jar"

if [[ ! -f "$KOTLIN_STDLIB_JAR" || ! -f "$KOTLIN_TEST_JAR" || ! -f "$KOTLIN_TEST_JUNIT5_JAR" ]]; then
    echo "ERROR: Missing kotlin-stdlib.jar, kotlin-test.jar, or kotlin-test-junit5.jar under $KOTLINC_HOME/lib" >&2
    exit 1
fi

BASE_TMP="${JUNIE_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p "$BASE_TMP"
WORK_DIR="$(mktemp -d "${BASE_TMP%/}/schnorr448-kotlin-test.XXXXXX")"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

export JUNIE_TMPDIR="${JUNIE_TMPDIR:-$WORK_DIR/native-tmp}"
mkdir -p "$JUNIE_TMPDIR"

echo "Using JAVA_HOME=$JAVA_HOME"
echo "Using KOTLINC=$KOTLINC_BIN"

MAIN_JAR="$WORK_DIR/schnorr448.jar"
TEST_JAR="$WORK_DIR/schnorr448-test.jar"
JUNIT_STUB_SRC="$WORK_DIR/JUnitJupiterTestStub.kt"
JUNIT_STUB_JAR="$WORK_DIR/junit-jupiter-stub.jar"

printf '%s\n' \
    'package org.junit.jupiter.api' \
    '@Target(AnnotationTarget.FUNCTION)' \
    '@Retention(AnnotationRetention.RUNTIME)' \
    'annotation class Test' > "$JUNIT_STUB_SRC"

COMMON_KOTLINC_FLAGS=(-Werror -jvm-target 22)

"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" "$JUNIT_STUB_SRC" -d "$JUNIT_STUB_JAR"
TEST_COMPILE_JARS="$KOTLIN_TEST_JAR:$KOTLIN_TEST_JUNIT5_JAR:$JUNIT_STUB_JAR"

echo "[1/2] Compiling schnorr448..."
"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" \
    "$KOTLIN_DIR"/src/main/kotlin/org/lnpbp/schnorr448/*.kt \
    -d "$MAIN_JAR"

echo "[2/2] Compiling schnorr448 tests..."
"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" \
    -cp "$MAIN_JAR:$TEST_COMPILE_JARS" \
    "-Xfriend-paths=$MAIN_JAR" \
    "$KOTLIN_DIR"/src/test/kotlin/org/lnpbp/schnorr448/*.kt \
    -d "$TEST_JAR"

RUNTIME_CP="$KOTLIN_STDLIB_JAR:$KOTLIN_TEST_JAR:$JUNIT_STUB_JAR:$MAIN_JAR:$TEST_JAR"

echo "Running test suite (on-demand Zig native library build)..."
(
    cd "$REPO_ROOT"
    "$JAVA_BIN" --enable-native-access=ALL-UNNAMED -ea \
        -cp "$RUNTIME_CP" \
        org.lnpbp.schnorr448.TestMainKt
)
