import Foundation
import PackagePlugin

@main
struct ZigBuildPlugin: BuildToolPlugin {
    private static func findZigPath(env: [String: String]) throws -> String {
        if let explicit = env["ZIG"], !explicit.isEmpty, FileManager.default.isExecutableFile(atPath: explicit) {
            return explicit
        }
        var searchDirs: [String] = []
        if let pathEnv = env["PATH"] {
            searchDirs.append(contentsOf: pathEnv.split(separator: ":").map(String.init))
        }
        searchDirs.append(contentsOf: ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"])
        for dir in searchDirs {
            let candidate = "\(dir)/zig"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        throw ZigPluginError.zigNotFound
    }

    private static func collectInputs(in directory: URL) -> [URL] {
        var files: [URL] = []
        let resolved = directory.resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(
            at: resolved,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else {
            return files
        }
        for case let url as URL in enumerator {
            if url.pathExtension == "zig" || url.pathExtension == "h" {
                files.append(url)
            }
        }
        return files
    }

    private static func hostTarget(env: [String: String]) -> String {
        if let explicit = env["SCHNORR448_ZIG_TARGET"], !explicit.isEmpty {
            return explicit
        }
        #if os(macOS)
        #if arch(arm64)
        return "aarch64-macos.14.0"
        #elseif arch(x86_64)
        return "x86_64-macos.14.0"
        #else
        return ""
        #endif
        #else
        return ""
        #endif
    }

    private static func fnv1a64Hex(_ s: String) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for b in s.utf8 {
            hash ^= UInt64(b)
            hash &*= 0x0000_0100_0000_01b3
        }
        return String(hash, radix: 16)
    }

    func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] {
        let env = ProcessInfo.processInfo.environment
        let zigPath = try Self.findZigPath(env: env)
        let optimize = env["SCHNORR448_ZIG_OPTIMIZE"] ?? "ReleaseFast"
        let targetTriple = Self.hostTarget(env: env)

        let pkgDir = context.package.directoryURL
        let bundledZigDir = pkgDir.appendingPathComponent("zig")
        let repoRoot = pkgDir.deletingLastPathComponent()

        let protoSrc: URL
        let protoInclude: URL
        let decafRoot: URL
        let bundledProtoCApi = bundledZigDir.appendingPathComponent("src/c_api.zig").resolvingSymlinksInPath()
        if FileManager.default.fileExists(atPath: bundledProtoCApi.path) {
            protoSrc = bundledZigDir.appendingPathComponent("src").resolvingSymlinksInPath()
            protoInclude = bundledZigDir.appendingPathComponent("include").resolvingSymlinksInPath()
            decafRoot = bundledZigDir.appendingPathComponent("decaf448").resolvingSymlinksInPath()
        } else {
            protoSrc = repoRoot.appendingPathComponent("src")
            protoInclude = repoRoot.appendingPathComponent("include")
            decafRoot = repoRoot.appendingPathComponent("deps/decaf448.zig")
        }

        let protoCApi = protoSrc.appendingPathComponent("c_api.zig")
        let decafCApi = decafRoot.appendingPathComponent("src/c_api.zig")
        let decafModRoot = decafRoot.appendingPathComponent("src/root.zig")

        let keyHash = Self.fnv1a64Hex("schnorr448-0.1.0|\(optimize)|\(targetTriple)")
        let outLibDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("schnorr448-swift-\(keyHash)").path

        let workDir = context.pluginWorkDirectoryURL
        let stampSwift = workDir.appendingPathComponent("_ZigBuildStamp.swift")
        let localCache = workDir.appendingPathComponent("zig-local-cache").path
        let globalCache = workDir.appendingPathComponent("zig-global-cache").path

        let inputs = Self.collectInputs(in: protoSrc)
            + Self.collectInputs(in: protoInclude)
            + Self.collectInputs(in: decafRoot.appendingPathComponent("src"))
            + Self.collectInputs(in: decafRoot.appendingPathComponent("include"))

        let inlineScript = """
        out_dir="$1"
        shift
        mkdir -p "$out_dir" "$1" "$2"
        export ZIG_LOCAL_CACHE_DIR="$1"
        export ZIG_GLOBAL_CACHE_DIR="$2"
        if [ -n "$5" ]; then
            "$3" build-lib -static "-O$4" -fPIC "-target" "$5" "-femit-bin=$out_dir/libdecaf448.a" "-Mroot=$6"
            "$3" build-lib -static "-O$4" -fPIC "-target" "$5" "-femit-bin=$out_dir/libschnorr448.a" --dep decaf448 "-Mroot=$7" "-Mdecaf448=$8"
        else
            "$3" build-lib -static "-O$4" -fPIC "-femit-bin=$out_dir/libdecaf448.a" "-Mroot=$6"
            "$3" build-lib -static "-O$4" -fPIC "-femit-bin=$out_dir/libschnorr448.a" --dep decaf448 "-Mroot=$7" "-Mdecaf448=$8"
        fi
        printf '%s\\n' 'internal enum _Schnorr448ZigBuildStamp {}' > "$9"
        """

        return [
            .buildCommand(
                displayName: "Compile libdecaf448.a and libschnorr448.a via Zig (\(optimize))",
                executable: URL(fileURLWithPath: "/bin/sh"),
                arguments: [
                    "-eu",
                    "-c",
                    inlineScript,
                    "zig-build",
                    outLibDir,
                    localCache,
                    globalCache,
                    zigPath,
                    optimize,
                    targetTriple,
                    decafCApi.path,
                    protoCApi.path,
                    decafModRoot.path,
                    stampSwift.path,
                ],
                inputFiles: inputs,
                outputFiles: [stampSwift]
            ),
        ]
    }
}

enum ZigPluginError: Error, CustomStringConvertible {
    case zigNotFound

    var description: String {
        "Failed to locate `zig` executable (install Zig 0.17.1+, set `ZIG=/path/to/zig`, or set `SCHNORR448_LIB_DIR`)"
    }
}
