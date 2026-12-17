package org.lnpbp.schnorr448

import java.lang.foreign.Arena
import java.lang.foreign.SymbolLookup
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat

/**
 * Resolves and loads `libdecaf448` and `libschnorr448` into `Arena.global()` via
 * Project Panama `SymbolLookup.libraryLookup`.
 *
 * 1. When `SCHNORR448_LIB_DIR` is set (with optional `DECAF448_LIB_DIR`, defaulting to
 *    `SCHNORR448_LIB_DIR`), prebuilt shared libraries are loaded directly from those directories.
 * 2. When prebuilt native libraries are embedded inside the JAR under
 *    `/org/lnpbp/schnorr448/native/<os>-<arch>/`, they are extracted to a content-addressed
 *    temporary cache directory and loaded without requiring `zig` at runtime.
 * 3. Otherwise, `deps/decaf448.zig/src/c_api.zig` and `src/c_api.zig` are compiled on demand via
 *    `zig build-lib -dynamic` into a deterministic temporary cache directory with isolated
 *    `ZIG_LOCAL_CACHE_DIR` and `ZIG_GLOBAL_CACHE_DIR`.
 */
internal object NativeLibrary {
    val decaf448Lookup: SymbolLookup
    val schnorr448Lookup: SymbolLookup

    init {
        val (decafPath, protoPath) = resolveLibraryPaths()
        decaf448Lookup = SymbolLookup.libraryLookup(decafPath, Arena.global())
        schnorr448Lookup = SymbolLookup.libraryLookup(protoPath, Arena.global())
    }

    private data class ZigSources(
        val protoSrc: Path,
        val decafRoot: Path,
    )

    private fun sharedLibNames(base: String): List<String> {
        val mapped = System.mapLibraryName(base)
        val os = System.getProperty("os.name", "").lowercase()
        return if (os.contains("win")) {
            listOf(mapped, "lib$base.dll").distinct()
        } else {
            listOf(mapped)
        }
    }

    private fun findExistingSharedLib(dir: Path, base: String): Path {
        val candidates = sharedLibNames(base).map { dir.resolve(it) }
        return candidates.firstOrNull { Files.isRegularFile(it) }
            ?: throw IllegalStateException(
                "Missing prebuilt shared library for `$base` in `$dir` (tried: ${candidates.joinToString()})"
            )
    }

    private fun resolveLibraryPaths(): Pair<Path, Path> {
        val schnorrLibDir = System.getenv("SCHNORR448_LIB_DIR")?.takeIf { it.isNotEmpty() }
        if (schnorrLibDir != null) {
            val protoDir = Path.of(schnorrLibDir).toAbsolutePath().normalize()
            val decafDir = System.getenv("DECAF448_LIB_DIR")
                ?.takeIf { it.isNotEmpty() }
                ?.let { Path.of(it).toAbsolutePath().normalize() }
                ?: protoDir
            val decafLib = findExistingSharedLib(decafDir, "decaf448")
            val protoLib = findExistingSharedLib(protoDir, "schnorr448")
            return decafLib to protoLib
        }

        val tmpBase = sequenceOf(
            System.getenv("JUNIE_TMPDIR"),
            System.getenv("TMPDIR"),
            System.getProperty("java.io.tmpdir"),
        ).firstOrNull { !it.isNullOrEmpty() }
            ?: throw IllegalStateException("Unable to determine system temporary directory")

        tryExtractBundledResources(tmpBase)?.let { return it }

        val sources = locateZigSources()
        val zigBin = System.getenv("ZIG")?.takeIf { it.isNotEmpty() } ?: "zig"
        val zigOptimize = System.getenv("SCHNORR448_ZIG_OPTIMIZE")?.takeIf { it.isNotEmpty() } ?: "ReleaseFast"
        val zigTarget = System.getenv("SCHNORR448_ZIG_TARGET")?.takeIf { it.isNotEmpty() }

        val cacheKey = computeSourceFingerprint(sources, zigBin, zigOptimize, zigTarget)
        val cacheRoot = Path.of(tmpBase).toAbsolutePath().normalize()
            .resolve("schnorr448-kotlin-native-cache")
            .resolve(cacheKey)
        Files.createDirectories(cacheRoot)

        val decafFileName = System.mapLibraryName("decaf448")
        val protoFileName = System.mapLibraryName("schnorr448")
        val decafFinal = cacheRoot.resolve(decafFileName)
        val protoFinal = cacheRoot.resolve(protoFileName)

        if (Files.isRegularFile(decafFinal) && Files.isRegularFile(protoFinal)) {
            return decafFinal to protoFinal
        }

        synchronized(NativeLibrary::class.java) {
            if (Files.isRegularFile(decafFinal) && Files.isRegularFile(protoFinal)) {
                return decafFinal to protoFinal
            }

            val buildScratch = Files.createTempDirectory(cacheRoot, "zig-build-")
            try {
                val localCache = buildScratch.resolve("zig-local-cache")
                val globalCache = buildScratch.resolve("zig-global-cache")
                Files.createDirectories(localCache)
                Files.createDirectories(globalCache)

                val decafTmp = buildScratch.resolve(decafFileName)
                val protoTmp = buildScratch.resolve(protoFileName)

                val decafCApi = sources.decafRoot.resolve("src").resolve("c_api.zig")
                val decafModRoot = sources.decafRoot.resolve("src").resolve("root.zig")
                val protoCApi = sources.protoSrc.resolve("c_api.zig")

                compileZigDynamicLib(
                    zigBin = zigBin,
                    localCache = localCache,
                    globalCache = globalCache,
                    outFile = decafTmp,
                    zigOptimize = zigOptimize,
                    zigTarget = zigTarget,
                    moduleArgs = listOf("-Mroot=$decafCApi"),
                )

                compileZigDynamicLib(
                    zigBin = zigBin,
                    localCache = localCache,
                    globalCache = globalCache,
                    outFile = protoTmp,
                    zigOptimize = zigOptimize,
                    zigTarget = zigTarget,
                    moduleArgs = listOf(
                        "--dep",
                        "decaf448",
                        "-Mroot=$protoCApi",
                        "-Mdecaf448=$decafModRoot",
                    ),
                )

                moveAtomicallyOrReplace(decafTmp, decafFinal)
                moveAtomicallyOrReplace(protoTmp, protoFinal)
            } finally {
                deleteRecursivelyBestEffort(buildScratch)
            }
        }

        return decafFinal to protoFinal
    }

    private fun hostResourcePlatform(): Triple<String, String, String>? {
        val osProp = System.getProperty("os.name", "").lowercase()
        val archProp = System.getProperty("os.arch", "").lowercase()

        val archNorm = when (archProp) {
            "aarch64", "arm64" -> "aarch64"
            "x86_64", "amd64" -> "x86_64"
            else -> return null
        }

        return when {
            osProp.contains("mac") || osProp.contains("darwin") ->
                Triple("macos-$archNorm", "libdecaf448.dylib", "libschnorr448.dylib")
            osProp.contains("win") ->
                Triple("windows-$archNorm", "decaf448.dll", "schnorr448.dll")
            osProp.contains("linux") ->
                Triple("linux-$archNorm", "libdecaf448.so", "libschnorr448.so")
            else -> null
        }
    }

    private fun tryExtractBundledResources(tmpBase: String): Pair<Path, Path>? {
        val (platformDir, decafFileName, protoFileName) = hostResourcePlatform() ?: return null
        val baseRes = "/org/lnpbp/schnorr448/native/$platformDir"
        val decafBytes = NativeLibrary::class.java
            .getResourceAsStream("$baseRes/$decafFileName")
            ?.use { it.readAllBytes() }
            ?: return null
        val protoBytes = NativeLibrary::class.java
            .getResourceAsStream("$baseRes/$protoFileName")
            ?.use { it.readAllBytes() }
            ?: return null

        val md = MessageDigest.getInstance("SHA-256")
        md.update(platformDir.toByteArray(StandardCharsets.UTF_8))
        md.update(0.toByte())
        md.update(decafBytes)
        md.update(0.toByte())
        md.update(protoBytes)
        val hash = HexFormat.of().formatHex(md.digest()).substring(0, 32)

        val cacheRoot = Path.of(tmpBase).toAbsolutePath().normalize()
            .resolve("schnorr448-kotlin-native-cache")
            .resolve("bundled-$platformDir-$hash")
        val decafFinal = cacheRoot.resolve(decafFileName)
        val protoFinal = cacheRoot.resolve(protoFileName)

        if (Files.isRegularFile(decafFinal) && Files.isRegularFile(protoFinal)) {
            return decafFinal to protoFinal
        }

        synchronized(NativeLibrary::class.java) {
            if (Files.isRegularFile(decafFinal) && Files.isRegularFile(protoFinal)) {
                return decafFinal to protoFinal
            }
            Files.createDirectories(cacheRoot)
            val stageDir = Files.createTempDirectory(cacheRoot, "extract-")
            try {
                val decafTmp = stageDir.resolve(decafFileName)
                val protoTmp = stageDir.resolve(protoFileName)
                Files.write(decafTmp, decafBytes)
                Files.write(protoTmp, protoBytes)
                moveAtomicallyOrReplace(decafTmp, decafFinal)
                moveAtomicallyOrReplace(protoTmp, protoFinal)
            } finally {
                deleteRecursivelyBestEffort(stageDir)
            }
        }
        return decafFinal to protoFinal
    }

    private fun moveAtomicallyOrReplace(src: Path, dst: Path) {
        try {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: Exception) {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun deleteRecursivelyBestEffort(root: Path) {
        if (!Files.exists(root)) return
        try {
            Files.walk(root).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach { p ->
                    try {
                        Files.deleteIfExists(p)
                    } catch (_: Exception) {
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun compileZigDynamicLib(
        zigBin: String,
        localCache: Path,
        globalCache: Path,
        outFile: Path,
        zigOptimize: String,
        zigTarget: String?,
        moduleArgs: List<String>,
    ) {
        val cmd = ArrayList<String>(12 + moduleArgs.size)
        cmd.add(zigBin)
        cmd.add("build-lib")
        cmd.add("-dynamic")
        cmd.add("-O$zigOptimize")
        cmd.add("-femit-bin=$outFile")
        if (zigTarget != null) {
            cmd.add("-target")
            cmd.add(zigTarget)
        }
        val os = System.getProperty("os.name", "").lowercase()
        if (!os.contains("win")) {
            cmd.add("-fPIC")
        }
        cmd.addAll(moduleArgs)

        val pb = ProcessBuilder(cmd)
        pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.toString()
        pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.toString()
        pb.redirectErrorStream(true)

        val proc = try {
            pb.start()
        } catch (err: Exception) {
            throw IllegalStateException(
                "Failed to invoke Zig compiler `$zigBin` (${err.message}); install Zig 0.17.1+ " +
                    "(or set `ZIG=/path/to/zig`), or set `SCHNORR448_LIB_DIR` to prebuilt shared libraries",
                err,
            )
        }
        val output = String(proc.inputStream.readAllBytes(), StandardCharsets.UTF_8)
        val exit = proc.waitFor()
        if (exit != 0) {
            throw IllegalStateException(
                "`$zigBin build-lib -dynamic` failed with exit code $exit while building `$outFile`:\n$output"
            )
        }
    }

    private fun locateZigSources(): ZigSources {
        val searchStarts = LinkedHashSet<Path>()
        System.getenv("SCHNORR448_ZIG_DIR")?.takeIf { it.isNotEmpty() }?.let {
            searchStarts.add(Path.of(it).toAbsolutePath().normalize())
        }
        searchStarts.add(Path.of("").toAbsolutePath().normalize())
        try {
            val codeLoc = NativeLibrary::class.java.protectionDomain?.codeSource?.location
            if (codeLoc != null) {
                searchStarts.add(Path.of(codeLoc.toURI()).toAbsolutePath().normalize())
            }
        } catch (_: Exception) {
        }

        for (start in searchStarts) {
            var cur: Path? = if (Files.isDirectory(start)) start else start.parent
            while (cur != null) {
                val zigCandidates = listOf(
                    cur,
                    cur.resolve("zig"),
                    cur.resolve("kotlin").resolve("zig"),
                )
                for (zigDir in zigCandidates) {
                    val protoSrc = zigDir.resolve("src")
                    val decafRoot = zigDir.resolve("decaf448")
                    if (isValidSourcePair(protoSrc, decafRoot)) {
                        return ZigSources(
                            protoSrc.toRealPath(),
                            decafRoot.toRealPath(),
                        )
                    }
                }

                val repoProto = cur.resolve("src")
                val repoDecaf = cur.resolve("deps").resolve("decaf448.zig")
                if (isValidSourcePair(repoProto, repoDecaf)) {
                    return ZigSources(
                        repoProto.toRealPath(),
                        repoDecaf.toRealPath(),
                    )
                }

                cur = cur.parent
            }
        }

        throw IllegalStateException(
            "Unable to locate bundled Zig sources (`kotlin/zig/` or repository `src/` + `deps/decaf448.zig/`)"
        )
    }

    private fun isValidSourcePair(protoSrc: Path, decafRoot: Path): Boolean {
        return Files.isRegularFile(protoSrc.resolve("c_api.zig")) &&
            Files.isRegularFile(decafRoot.resolve("src").resolve("c_api.zig")) &&
            Files.isRegularFile(decafRoot.resolve("src").resolve("root.zig"))
    }

    private fun computeSourceFingerprint(
        sources: ZigSources,
        zigBin: String,
        zigOptimize: String,
        zigTarget: String?,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun updateStr(s: String) {
            md.update(s.toByteArray(StandardCharsets.UTF_8))
            md.update(0.toByte())
        }
        updateStr(zigBin)
        updateStr(zigOptimize)
        updateStr(zigTarget ?: "native")
        updateStr(System.getProperty("os.name", ""))
        updateStr(System.getProperty("os.arch", ""))

        for (dir in listOf(sources.protoSrc, sources.decafRoot.resolve("src"))) {
            Files.walk(dir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) && it.toString().endsWith(".zig") }
                    .sorted()
                    .forEach { file ->
                        updateStr(dir.relativize(file).toString())
                        md.update(Files.readAllBytes(file))
                        md.update(0.toByte())
                    }
            }
        }
        return HexFormat.of().formatHex(md.digest()).substring(0, 32)
    }
}
