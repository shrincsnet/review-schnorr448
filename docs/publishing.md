# Publishing `schnorr448` Language Packages

All four wrapper packages use the canonical package/artifact name **`schnorr448`** and bundle precompiled native/WebAssembly artifacts built via Zig `0.17.1` so downstream users **do not need Zig installed** when installing from a package registry:

| Language | Package / Artifact Name | Target Registry | Bundled Binary Artifacts | Staging / Build Command |
| --- | --- | --- | --- | --- |
| **Swift** | `schnorr448` (`<scope>.schnorr448`) | Swift Package Registry (SE-0292) & Swift Package Index (Git) | `staticLibrary` `.artifactbundle` (macOS `arm64`/`x86_64`, iOS + Simulators, Linux `gnu`/`musl`) | `./swift/scripts/package.sh` |
| **Python** | `schnorr448` | PyPI (`pypi.org`) | Symlink-free `sdist` + 8 `py3-none-<platform>` wheels (macOS, `manylinux`, `musllinux`, Windows) | `./python/scripts/build_dist.py` |
| **Kotlin / JVM** | `schnorr448` (`org.lnpbp:schnorr448`) | Sonatype Maven Central Portal (`central.sonatype.com`) | Cross-platform shared libs in JAR + `-sources.jar` + `-javadoc.jar` + `.pom` + GPG `.asc` + checksums | `./kotlin/scripts/package-maven.sh --sign` |
| **JavaScript / TS** | `schnorr448` | npm (`npmjs.com`) | Universal zero-import `wasm32-freestanding` module (`wasm/schnorr448.wasm`, ~66 KB) + `.d.ts` types | `(cd js && npm pack)` |

---

## Prerequisites (Release Machine)

Ensure the git submodule is initialized and **Zig `0.17.1`** is on `PATH` (or exported as `ZIG=/path/to/zig`):

```sh
git submodule update --init --recursive
zig version # 0.17.1
```

---

## 1. Swift — Swift Package Registry & Swift Package Index (`schnorr448`)

Swift Package Manager rejects versioned dependencies that use `.unsafeFlags(...)` or contain symlinks pointing outside the package root. `./swift/scripts/package.sh` cross-compiles `libdecaf448` + `libschnorr448` across 9 Apple and Linux targets into a Swift 6 `staticLibrary` `.artifactbundle` (`Artifacts/_CSchnorr448.artifactbundle`) and stages a clean, symlink-free package directory at `swift/dist/schnorr448` (package name `schnorr448`, library product `schnorr448`, Swift module `Schnorr448`).

### Step 1: Stage the Release Package

```sh
./swift/scripts/package.sh --version 0.1.0
```

### Step 2A: Publish to a Swift Package Registry (SE-0292)

Supported by GitHub's Swift Package Registry, AWS CodeArtifact, JFrog Artifactory, Tuist Registry, etc.:

```sh
# 1. Authenticate with your registry
swift package-registry login https://<registry-host>/login --token "<REGISTRY_TOKEN>"

# 2. Dry-run verification (creates and validates <scope>.schnorr448-0.1.0.zip locally)
mkdir -p /tmp/schnorr448-swift-dryrun
swift package-registry publish <scope>.schnorr448 0.1.0 \
    --package-path swift/dist/schnorr448 \
    --url https://<registry-host> \
    --scratch-directory /tmp/schnorr448-swift-dryrun \
    --dry-run

# 3. Publish (add --signing-identity or --private-key-path/--cert-chain-paths if registry enforces signing)
swift package-registry publish <scope>.schnorr448 0.1.0 \
    --package-path swift/dist/schnorr448 \
    --url https://<registry-host>
```

Downstream `Package.swift` usage from registry:

```swift
dependencies: [
    .package(id: "<scope>.schnorr448", from: "0.1.0"),
],
targets: [
    .target(name: "MyTarget", dependencies: ["schnorr448"]),
]
```

### Step 2B: Publish via Git Repository & Swift Package Index (`swiftpackageindex.com`)

SwiftPM Git URL dependencies require `Package.swift` at the root of a Git repository (not inside a monorepo subdirectory). Push the staged `swift/dist/schnorr448` tree to a dedicated release repository (keep the repository URL ending in `/schnorr448` or `/schnorr448.git` so SwiftPM's URL-derived package identity is `schnorr448`):

```sh
cd swift/dist/schnorr448
git init -b main
git add .
git commit -m "Release schnorr448 0.1.0"
git tag 0.1.0
git remote add origin git@github.com:<org>/schnorr448-swift.git # or git@github.com:<org>/schnorr448.git
git push -u origin main --tags
```

Then register the repository URL on **[Swift Package Index](https://swiftpackageindex.com/add-a-package)**.

---

## 2. Python — PyPI (`schnorr448`)

`python/setup.py` and `./python/scripts/build_dist.py` produce:
1. A self-contained `sdist` (`schnorr448-0.1.0.tar.gz`) with all `zig/` symlinks dereferenced into regular `.zig`/`.h` files plus `LICENSE` and `README.md`.
2. Eight ABI-independent (`ctypes`) binary wheels (`py3-none-<platform>`) cross-compiled via Zig so a single wheel per OS/CPU serves every Python 3.9+ interpreter (`macosx_14_0_arm64`, `macosx_14_0_x86_64`, `manylinux_2_17_x86_64`, `manylinux_2_17_aarch64`, `musllinux_1_1_x86_64`, `musllinux_1_1_aarch64`, `win_amd64`, `win_arm64`).

### Step 1: Build `sdist` and All Platform Wheels

```sh
./python/scripts/build_dist.py
# Emits 9 artifacts into python/dist/:
#   schnorr448-0.1.0.tar.gz
#   schnorr448-0.1.0-py3-none-macosx_14_0_arm64.whl
#   schnorr448-0.1.0-py3-none-macosx_14_0_x86_64.whl
#   schnorr448-0.1.0-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
#   schnorr448-0.1.0-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl
#   schnorr448-0.1.0-py3-none-musllinux_1_1_x86_64.whl
#   schnorr448-0.1.0-py3-none-musllinux_1_1_aarch64.whl
#   schnorr448-0.1.0-py3-none-win_amd64.whl
#   schnorr448-0.1.0-py3-none-win_arm64.whl
```

### Step 2: Optional Upload to TestPyPI

Create an API token at `https://test.pypi.org/manage/account/token/` and run:

```sh
UV_PUBLISH_TOKEN="<TESTPYPI_API_TOKEN>" \
    uv publish --publish-url https://test.pypi.org/legacy/ python/dist/*
```

### Step 3: Publish to PyPI

Create a scoped PyPI API token at `https://pypi.org/manage/account/token/` (or configure Trusted Publishing OIDC in GitHub Actions) and run:

```sh
UV_PUBLISH_TOKEN="<PYPI_API_TOKEN>" uv publish python/dist/*
```

*(Alternative with `twine`: `python3 -m twine upload python/dist/*`.)*

---

## 3. Kotlin / JVM — Sonatype Maven Central Portal (`schnorr448`)

The Kotlin module publishes artifact **`schnorr448`** (`<groupId>:schnorr448:0.1.0`, defaulting to `org.lnpbp:schnorr448:0.1.0`) with freestanding shared libraries cross-compiled via Zig and embedded inside `schnorr448-0.1.0.jar` under `/org/lnpbp/schnorr448/native/{macos,linux,windows}-{aarch64,x86_64}/`.

### One-Time Sonatype Central Portal Setup

1. Sign in at **[https://central.sonatype.com](https://central.sonatype.com)** and verify your namespace under **Publishing -> Namespaces**:
   - `org.lnpbp` (via DNS TXT record on `lnpbp.org`), **or**
   - `io.github.bp-wg` (via GitHub repository verification under `BP-WG` — pass `--group io.github.bp-wg` below if using this namespace).
2. Ensure your release GPG public key is published to a public keyserver verified by Central Portal:
   ```sh
   gpg --keyserver hkps://keys.openpgp.org --send-keys <GPG_KEY_ID>
   ```
3. Generate a **User Token** (`CENTRAL_TOKEN_USER` and `CENTRAL_TOKEN_PASS`) at **[https://central.sonatype.com/account](https://central.sonatype.com/account)**.

### Step 1: Build & Sign the Maven Central Deployment Bundle

Requires OpenJDK 22+, `kotlinc`, `zig`, and `gpg` (no Gradle installation or network required):

```sh
./kotlin/scripts/package-maven.sh \
    --group org.lnpbp \
    --version 0.1.0 \
    --sign \
    --gpg-key <GPG_KEY_ID>
# Produces:
#   kotlin/dist/schnorr448-0.1.0-central-bundle.zip
```

*(If you prefer building via Gradle: `gradle -p kotlin publishMavenJavaPublicationToStagingDeployRepository -PmavenGroup=org.lnpbp -PmavenVersion=0.1.0 -PuseGpgCmd=true -Psigning.gnupg.keyName=<GPG_KEY_ID>`.)*

### Step 2: Upload to Maven Central Portal

Either upload `kotlin/dist/schnorr448-0.1.0-central-bundle.zip` manually at **[https://central.sonatype.com/publishing/deployments](https://central.sonatype.com/publishing/deployments)** (*Publish Component*), or publish via the Central Portal Publisher API:

```sh
AUTH_BEARER="$(printf '%s:%s' "$CENTRAL_TOKEN_USER" "$CENTRAL_TOKEN_PASS" | base64 | tr -d '\n')"

curl --fail -X POST \
    -H "Authorization: Bearer $AUTH_BEARER" \
    -F "bundle=@kotlin/dist/schnorr448-0.1.0-central-bundle.zip" \
    "https://central.sonatype.com/api/v1/publisher/upload?name=schnorr448-0.1.0&publishingType=AUTOMATIC"
```

*(Use `publishingType=USER_MANAGED` instead of `AUTOMATIC` if you want to inspect the validated deployment in the Central Portal UI before clicking **Publish**.)*

---

## 4. JavaScript / TypeScript — npm Registry (`schnorr448`)

`js/package.json` configures `prepack` (`js/scripts/prepare-pack.js`) to automatically compile the ~66 KB zero-import `wasm/schnorr448.wasm` binary and copy the root `LICENSE` into the package before tarball creation, and `postpack` to clean both temporary artifacts up afterward so the git working tree remains clean.

- **Node.js / Deno / Bun** automatically load the bundled `wasm/schnorr448.wasm` on import.
- **Browsers & Edge Workers** can import or bundle the exported `schnorr448/schnorr448.wasm` subpath and pass its bytes to `initSync(wasmBytes)`.

### Step 1: Authenticate & Dry-Run Check

```sh
npm login
cd js
npm publish --dry-run
```

Verify the `Tarball Contents` output lists `wasm/schnorr448.wasm`, `LICENSE`, `README.md`, `package.json`, and `src/*.{js,d.ts}` (`name: schnorr448`).

### Step 2: Publish to npm

```sh
cd js
npm publish --access public
```

*(When publishing from GitHub Actions with OIDC `id-token: write` permission, append `--provenance`.)*

---

## Version Bump Checklist

When releasing a new version `X.Y.Z`, update the version string in:
- `build.zig.zon` (`.version = "X.Y.Z"`)
- `Cargo.toml` (`[workspace.package] version = "X.Y.Z"`) and `rust/schnorr448/Cargo.toml` (`schnorr448-ffi` dependency version)
- `swift/`: pass `--version X.Y.Z` to `./swift/scripts/package.sh` and `swift package-registry publish`
- `python/pyproject.toml` (`version = "X.Y.Z"`)
- `kotlin/build.gradle.kts` (`default` `mavenVersion`) or pass `--version X.Y.Z` to `./kotlin/scripts/package-maven.sh`
- `js/package.json` (`"version": "X.Y.Z"`)
