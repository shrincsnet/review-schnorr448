const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const decaf448_dep = b.dependency("decaf448", .{
        .target = target,
        .optimize = optimize,
    });
    const decaf448_mod = decaf448_dep.module("decaf448");
    const decaf448_lib = decaf448_dep.artifact("decaf448");

    // Public pure-Zig module (no exported C symbols, safe for downstream Zig
    // packages that also link libdecaf448.a / libschnorr448.a).
    const mod = b.addModule("schnorr448", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    // Static C library artifact (`libschnorr448.a`) rooted at
    // `src/c_api.zig` with zero libc dependency, exporting ONLY Schnorr,
    // BIP-32, and MuSig2 symbols so it links cleanly alongside `libdecaf448.a`.
    const c_api_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "schnorr448",
        .root_module = c_api_mod,
    });
    lib.installHeader(
        b.path("include/schnorr448.h"),
        "schnorr448.h",
    );
    b.installArtifact(lib);

    // Pure-Zig unit and integration test suite (hash, schnorr, bip32, musig2, root).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Translate the freestanding C header (which includes "decaf448.h") for
    // C ABI parity and dual-library integration tests.
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("include/schnorr448.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    translate_c.addIncludePath(decaf448_dep.path("include"));
    const c_header_mod = translate_c.createModule();

    // C API unit & header-parity test suite (imports `c_header` and links
    // `libdecaf448.a` alongside `src/c_api.zig`).
    const c_api_test_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    c_api_test_mod.linkLibrary(decaf448_lib);
    const c_api_tests = b.addTest(.{
        .root_module = c_api_test_mod,
    });
    const run_c_api_tests = b.addRunArtifact(c_api_tests);

    // Dual-library static-archive link test: consumes ONLY the translated C
    // headers (`decaf448.h` + `schnorr448.h`) and links BOTH
    // `libdecaf448.a` and `libschnorr448.a` to prove zero duplicate
    // symbol collisions and full cross-library C ABI interoperability.
    const dual_lib_files = b.addWriteFiles();
    const dual_lib_src = dual_lib_files.add("dual_lib_c_abi_test.zig",
        \\const std = @import("std");
        \\const testing = std.testing;
        \\const c = @import("c_header");
        \\
        \\test "dual-library static link: libdecaf448.a + libschnorr448.a end-to-end" {
        \\    const seed = "decaf448-dual-library-c-abi-seed-0123456789";
        \\    var master: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&master, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_master_from_seed(&master, seed.ptr, seed.len),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_seckey_validate(&master.seckey),
        \\    );
        \\
        \\    var hardened: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&hardened, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xprv(&hardened, &master, c.SCHNORR448_HARDENED_BIT | 44),
        \\    );
        \\
        \\    var parent_xpub: c.schnorr448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_xpub_from_xprv(&parent_xpub, &hardened),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_validate(&parent_xpub.pubkey),
        \\    );
        \\
        \\    var child_xprv: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&child_xprv, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xprv(&child_xprv, &hardened, 7),
        \\    );
        \\
        \\    var child_xpub: c.schnorr448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xpub(&child_xpub, &parent_xpub, 7),
        \\    );
        \\
        \\    // Cross-check pubkey derivation via core libdecaf448.a symbol.
        \\    var direct_pk: c.decaf448_pubkey_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_from_seckey(&direct_pk, &child_xprv.seckey),
        \\    );
        \\    try testing.expectEqualSlices(u8, &direct_pk.bytes, &child_xpub.pubkey.bytes);
        \\    try testing.expectEqualSlices(u8, &child_xprv.chain_code.bytes, &child_xpub.chain_code.bytes);
        \\
        \\    // Sign with derived child secret key and verify with publicly derived xpub.
        \\    const digest: c.schnorr448_digest_t = .{ .bytes = @splat(0x42) };
        \\    const aux: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0x24) };
        \\    var sig: c.schnorr448_sig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_sign(&sig, &child_xprv.seckey, &digest, &aux),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_verify(&child_xpub.pubkey, &digest, &sig),
        \\    );
        \\}
        \\
        \\test "dual-library static link: BIP-32 tweak + MuSig2 + schnorr448_verify end-to-end" {
        \\    // Derive 3 independent signer keys via BIP-32.
        \\    const seeds = [3][]const u8{
        \\        "dual-lib-musig2-signer-0-seed-0001",
        \\        "dual-lib-musig2-signer-1-seed-0002",
        \\        "dual-lib-musig2-signer-2-seed-0003",
        \\    };
        \\    var sks: [3]c.decaf448_seckey_t = undefined;
        \\    defer c.decaf448_zeroize(&sks, @sizeOf(@TypeOf(sks)));
        \\    var pks: [3]c.decaf448_pubkey_t = undefined;
        \\    for (0..3) |i| {
        \\        var xprv: c.schnorr448_xprv_t = undefined;
        \\        defer c.decaf448_zeroize(&xprv, @sizeOf(c.schnorr448_xprv_t));
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_bip32_master_from_seed(&xprv, seeds[i].ptr, seeds[i].len),
        \\        );
        \\        sks[i] = xprv.seckey;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.DECAF448_OK),
        \\            c.decaf448_pubkey_from_seckey(&pks[i], &sks[i]),
        \\        );
        \\    }
        \\
        \\    // Sort public keys canonically while tracking corresponding secret keys.
        \\    var sorted_pks = pks;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_key_sort(&sorted_pks, 3),
        \\    );
        \\    var sorted_sks: [3]c.decaf448_seckey_t = undefined;
        \\    defer c.decaf448_zeroize(&sorted_sks, @sizeOf(@TypeOf(sorted_sks)));
        \\    for (0..3) |i| {
        \\        for (0..3) |j| {
        \\            if (std.mem.eql(u8, &sorted_pks[i].bytes, &pks[j].bytes)) {
        \\                sorted_sks[i] = sks[j];
        \\                break;
        \\            }
        \\        }
        \\    }
        \\
        \\    // Aggregate keys and apply a 2-level non-hardened BIP-32 watch-only tweak chain (/ 0 / 5).
        \\    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_key_agg(&ctx, &sorted_pks, 3),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_validate(&ctx.agg_pubkey),
        \\    );
        \\
        \\    var agg_xpub: c.schnorr448_xpub_t = .{
        \\        .pubkey = ctx.agg_pubkey,
        \\        .chain_code = .{ .bytes = @splat(0x55) },
        \\    };
        \\    var path_tweaks: [2]c.decaf448_tweak_t = undefined;
        \\    for ([_]u32{ 0, 5 }, 0..) |idx, level| {
        \\        var tw: c.decaf448_tweak_t = undefined;
        \\        var tweaked_direct: c.decaf448_pubkey_t = undefined;
        \\        const prev_pk = agg_xpub.pubkey;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_bip32_derive_xpub_tweak(&agg_xpub, &tw, &agg_xpub, idx),
        \\        );
        \\        // Cross-check tweak homomorphism with core libdecaf448.a symbol.
        \\        try testing.expectEqual(
        \\            @as(c_int, c.DECAF448_OK),
        \\            c.decaf448_pubkey_tweak_add(&tweaked_direct, &prev_pk, &tw),
        \\        );
        \\        try testing.expectEqualSlices(u8, &tweaked_direct.bytes, &agg_xpub.pubkey.bytes);
        \\
        \\        path_tweaks[level] = tw;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_musig2_apply_tweak(&ctx, &ctx, &tw),
        \\        );
        \\        try testing.expectEqualSlices(u8, &agg_xpub.pubkey.bytes, &ctx.agg_pubkey.bytes);
        \\    }
        \\
        \\    // Cooperative 3-of-3 signing: nonce_gen + counter_nonce_gen + deterministic_sign.
        \\    const digest: c.schnorr448_digest_t = .{ .bytes = @splat(0x7A) };
        \\    const rand0: c.schnorr448_musig2_session_rand_t = .{ .bytes = @splat(0x11) };
        \\    const aux2: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0x33) };
        \\
        \\    var sn0: c.schnorr448_musig2_secnonce_t = undefined;
        \\    var pn0: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    defer c.decaf448_zeroize(&sn0, @sizeOf(c.schnorr448_musig2_secnonce_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_gen(&sn0, &pn0, &rand0, &sorted_sks[0], &sorted_pks[0], &ctx.agg_pubkey, &digest, "dual", 4),
        \\    );
        \\
        \\    var sn1: c.schnorr448_musig2_secnonce_t = undefined;
        \\    var pn1: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    defer c.decaf448_zeroize(&sn1, @sizeOf(c.schnorr448_musig2_secnonce_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_counter_nonce_gen(&sn1, &pn1, 9, &sorted_sks[1], &sorted_pks[1], &ctx.agg_pubkey, &digest, null, 0),
        \\    );
        \\
        \\    const other_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0, pn1 };
        \\    var agg_other: c.schnorr448_musig2_aggnonce_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_agg(&agg_other, &other_pns, 2),
        \\    );
        \\
        \\    var pn2: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    var psig2: c.schnorr448_musig2_psig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_deterministic_sign(&pn2, &psig2, &sorted_sks[2], &agg_other, &sorted_pks, 3, &path_tweaks, 2, &digest, &aux2),
        \\    );
        \\
        \\    const all_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0, pn1, pn2 };
        \\    var aggnonce: c.schnorr448_musig2_aggnonce_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_agg(&aggnonce, &all_pns, 3),
        \\    );
        \\
        \\    var session: c.schnorr448_musig2_session_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_session_init(&session, &ctx, &aggnonce, &digest),
        \\    );
        \\
        \\    var psig0: c.schnorr448_musig2_psig_t = undefined;
        \\    var psig1: c.schnorr448_musig2_psig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sign(&psig0, &sn0, &sorted_sks[0], &session),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sign(&psig1, &sn1, &sorted_sks[1], &session),
        \\    );
        \\
        \\    // Verify all 3 partial signatures and aggregate into a standard 112-byte Schnorr signature.
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig0, &pn0, &sorted_pks[0], &session));
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig1, &pn1, &sorted_pks[1], &session));
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig2, &pn2, &sorted_pks[2], &session));
        \\
        \\    const psigs = [_]c.schnorr448_musig2_psig_t{ psig0, psig1, psig2 };
        \\    var agg_sig: c.schnorr448_sig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sig_agg(&agg_sig, &psigs, 3, &session),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_verify(&agg_xpub.pubkey, &digest, &agg_sig),
        \\    );
        \\}
        \\
    );
    const dual_lib_mod = b.createModule(.{
        .root_source_file = dual_lib_src,
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    dual_lib_mod.linkLibrary(decaf448_lib);
    dual_lib_mod.linkLibrary(lib);
    const dual_lib_tests = b.addTest(.{
        .root_module = dual_lib_mod,
    });
    const run_dual_lib_tests = b.addRunArtifact(dual_lib_tests);

    // The dependency's own test step includes its internal arithmetic, RFC
    // vectors and C ABI. Importing its module alone does not run those tests.
    const decaf_tests = decaf448_dep.builder.top_level_steps.get("test").?;
    const conformance_mod = b.createModule(.{
        .root_source_file = b.path("tests/conformance.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "schnorr448", .module = mod },
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    conformance_mod.linkLibrary(decaf448_lib);
    conformance_mod.linkLibrary(lib);
    const conformance_tests = b.addTest(.{ .root_module = conformance_mod });
    const run_conformance = b.addRunArtifact(conformance_tests);

    // The field is private to decaf448. Import it only into an isolated
    // test binary, without exposing coordinates in either library's API.
    const field_mod = b.createModule(.{
        .root_source_file = decaf448_dep.path("src/field.zig"),
    });
    const field_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/field.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "field", .module = field_mod }},
        }),
    });
    const conformance_step = b.step("test-conformance", "Run the independent protocol vectors and decaf448 tests");
    conformance_step.dependOn(&run_conformance.step);
    conformance_step.dependOn(&b.addRunArtifact(field_tests).step);
    conformance_step.dependOn(&decaf_tests.step);

    const test_step = b.step("test", "Run the protocol, C ABI, conformance and decaf448 suites");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_c_api_tests.step);
    test_step.dependOn(&run_dual_lib_tests.step);
    test_step.dependOn(conformance_step);

    // Freestanding 32-bit embedded cross-compilation verification (ARM Cortex-M4).
    const embedded_target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .none,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m4 },
    });
    const embedded_decaf448_dep = b.dependency("decaf448", .{
        .target = embedded_target,
        .optimize = optimize,
    });
    const embedded_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = embedded_target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = embedded_decaf448_dep.module("decaf448") },
        },
    });
    const embedded_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "schnorr448",
        .root_module = embedded_mod,
    });
    const check_embedded_step = b.step(
        "check-embedded",
        "Cross-compile libschnorr448.a for freestanding ARM Cortex-M4 (zero libc)",
    );
    check_embedded_step.dependOn(&embedded_lib.step);
}
