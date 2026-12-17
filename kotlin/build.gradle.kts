import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.20"
    `maven-publish`
    signing
}

group = providers.gradleProperty("mavenGroup").getOrElse("org.lnpbp")
version = providers.gradleProperty("mavenVersion").getOrElse("0.1.0")
description = "Hedged deterministic SHA-256 Schnorr signatures, HMAC-SHA256 BIP-32 derivation, and MuSig2* (BIP-0327) multi-signatures over Decaf448 (RFC 9496)."

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
}

java {
    sourceCompatibility = JavaVersion.VERSION_22
    targetCompatibility = JavaVersion.VERSION_22
    withSourcesJar()
    withJavadocJar()
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_22)
        allWarningsAsErrors.set(true)
    }
}

val generatedNativesDir = layout.buildDirectory.dir("generated-native-resources")

val compileZigNatives by tasks.registering {
    val repoRoot = projectDir.parentFile
    val protoSrc = repoRoot.resolve("src")
    val decafRoot = repoRoot.resolve("deps/decaf448.zig")
    inputs.dir(protoSrc)
    inputs.dir(decafRoot.resolve("src"))
    outputs.dir(generatedNativesDir)

    doLast {
        val zigBin = System.getenv("ZIG")?.takeIf { it.isNotEmpty() } ?: "zig"
        val optimize = System.getenv("SCHNORR448_ZIG_OPTIMIZE")?.takeIf { it.isNotEmpty() } ?: "ReleaseFast"
        val outBase = generatedNativesDir.get().asFile
        outBase.deleteRecursively()

        val cacheRoot = temporaryDir.resolve("zig-cache")
        val localCache = cacheRoot.resolve("local").apply { mkdirs() }
        val globalCache = cacheRoot.resolve("global").apply { mkdirs() }

        data class TargetSpec(
            val dir: String,
            val zigTarget: String,
            val decafName: String,
            val protoName: String,
            val pic: Boolean,
        )

        val targets = listOf(
            TargetSpec("macos-aarch64", "aarch64-macos.14.0", "libdecaf448.dylib", "libschnorr448.dylib", true),
            TargetSpec("macos-x86_64", "x86_64-macos.14.0", "libdecaf448.dylib", "libschnorr448.dylib", true),
            TargetSpec("linux-x86_64", "x86_64-linux-gnu", "libdecaf448.so", "libschnorr448.so", true),
            TargetSpec("linux-aarch64", "aarch64-linux-gnu", "libdecaf448.so", "libschnorr448.so", true),
            TargetSpec("windows-x86_64", "x86_64-windows-gnu", "decaf448.dll", "schnorr448.dll", false),
            TargetSpec("windows-aarch64", "aarch64-windows-gnu", "decaf448.dll", "schnorr448.dll", false),
        )

        fun runZig(outFile: java.io.File, zTarget: String, pic: Boolean, modArgs: List<String>) {
            val cmd = mutableListOf(
                zigBin,
                "build-lib",
                "-dynamic",
                "-O$optimize",
                "-fstrip",
                "-target",
                zTarget,
                "-femit-bin=${outFile.absolutePath}",
            )
            if (pic) cmd.add("-fPIC")
            cmd.addAll(modArgs)
            val pb = ProcessBuilder(cmd)
            pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.absolutePath
            pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.absolutePath
            pb.inheritIO()
            val rc = pb.start().waitFor()
            check(rc == 0) { "zig build-lib failed with exit code $rc for $zTarget" }
        }

        val decafCApi = decafRoot.resolve("src/c_api.zig").absolutePath
        val decafMod = decafRoot.resolve("src/root.zig").absolutePath
        val protoCApi = protoSrc.resolve("c_api.zig").absolutePath

        for (spec in targets) {
            val dir = outBase.resolve("org/lnpbp/schnorr448/native/${spec.dir}").apply { mkdirs() }
            runZig(dir.resolve(spec.decafName), spec.zigTarget, spec.pic, listOf("-Mroot=$decafCApi"))
            runZig(
                dir.resolve(spec.protoName),
                spec.zigTarget,
                spec.pic,
                listOf("--dep", "decaf448", "-Mroot=$protoCApi", "-Mdecaf448=$decafMod"),
            )
        }
    }
}

sourceSets.main {
    resources.srcDir(compileZigNatives)
}

tasks.withType<Jar>().configureEach {
    from(projectDir.parentFile.resolve("LICENSE")) {
        into("META-INF")
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "schnorr448"
            from(components["java"])
            pom {
                name.set("schnorr448")
                description.set(project.description)
                url.set("https://github.com/BP-WG/schnorr448")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                developers {
                    developer {
                        id.set("dr-orlovsky")
                        name.set("Dr Maxim Orlovsky")
                        email.set("orlovsky@lnp-bp.org")
                        organization.set("LNP/BP Standards Association")
                        organizationUrl.set("https://lnp-bp.org")
                    }
                }
                scm {
                    connection.set("scm:git:git://github.com/BP-WG/schnorr448.git")
                    developerConnection.set("scm:git:ssh://git@github.com:BP-WG/schnorr448.git")
                    url.set("https://github.com/BP-WG/schnorr448")
                }
            }
        }
    }
    repositories {
        maven {
            name = "stagingDeploy"
            url = layout.buildDirectory.dir("staging-deploy").get().asFile.toURI()
        }
    }
}

signing {
    val signingKey = providers.gradleProperty("signingKey").orNull ?: System.getenv("SIGNING_KEY")
    val signingPassword = providers.gradleProperty("signingPassword").orNull ?: System.getenv("SIGNING_PASSWORD")
    val useGpgCmd = providers.gradleProperty("useGpgCmd").map { it.toBoolean() }.getOrElse(false)

    if (!signingKey.isNullOrBlank()) {
        useInMemoryPgpKeys(signingKey, signingPassword ?: "")
        sign(publishing.publications["mavenJava"])
    } else if (useGpgCmd || project.hasProperty("signing.gnupg.keyName") || project.hasProperty("signing.keyId")) {
        if (useGpgCmd) {
            useGpgCmd()
        }
        sign(publishing.publications["mavenJava"])
    }
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
