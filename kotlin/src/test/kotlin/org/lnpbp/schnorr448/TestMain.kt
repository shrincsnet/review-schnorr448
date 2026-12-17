package org.lnpbp.schnorr448

import kotlin.system.exitProcess

private data class TestCase(
    val suite: String,
    val name: String,
    val run: () -> Unit,
)

fun main() {
    val ffi = Schnorr448FfiTest()
    val rfc = Rfc9496Test()
    val bip32 = SchnorrBip32Test()
    val musig2 = MuSig2Test()
    val conformance = ConformanceTest()

    val cases = listOf(
        // Schnorr448FfiTest (4 tests)
        TestCase("Schnorr448FfiTest", "cAbiLayoutsAndConstantsMatchHeaders", ffi::cAbiLayoutsAndConstantsMatchHeaders),
        TestCase("Schnorr448FfiTest", "ffiNullGuardsAndDualLibraryEndToEnd", ffi::ffiNullGuardsAndDualLibraryEndToEnd),
        TestCase("Schnorr448FfiTest", "ffiMatchesIndependentPythonOracleVector", ffi::ffiMatchesIndependentPythonOracleVector),
        TestCase("Schnorr448FfiTest", "ffiMusig2AndBip32TweakEndToEndAndNullGuards", ffi::ffiMusig2AndBip32TweakEndToEndAndNullGuards),

        // Rfc9496Test (4 tests)
        TestCase("Rfc9496Test", "b1MultiplesOfTheGeneratorAndIdentityRules", rfc::b1MultiplesOfTheGeneratorAndIdentityRules),
        TestCase("Rfc9496Test", "b2InvalidEncodingsInEachProtocolRole", rfc::b2InvalidEncodingsInEachProtocolRole),
        TestCase("Rfc9496Test", "b3EncodedOutputsRoundTripThroughGroupOperations", rfc::b3EncodedOutputsRoundTripThroughGroupOperations),
        TestCase("Rfc9496Test", "decafRequiresExactly56Bytes", rfc::decafRequiresExactly56Bytes),

        // SchnorrBip32Test (7 tests)
        TestCase("SchnorrBip32Test", "matchesIndependentPythonRfc9496Bip32SchnorrOracle", bip32::matchesIndependentPythonRfc9496Bip32SchnorrOracle),
        TestCase("SchnorrBip32Test", "schnorrDeterminismHedgingAndKeypairRoundtrip", bip32::schnorrDeterminismHedgingAndKeypairRoundtrip),
        TestCase("SchnorrBip32Test", "schnorrBoundaryKeysMalleabilityAndBitFlips", bip32::schnorrBoundaryKeysMalleabilityAndBitFlips),
        TestCase("SchnorrBip32Test", "bip32SeedBoundsChildIndexParsingAndHomomorphism", bip32::bip32SeedBoundsChildIndexParsingAndHomomorphism),
        TestCase("SchnorrBip32Test", "homomorphicTweakingAndCancellation", bip32::homomorphicTweakingAndCancellation),
        TestCase("SchnorrBip32Test", "decaf448ScalarAndElementGroupLaws", bip32::decaf448ScalarAndElementGroupLaws),
        TestCase("SchnorrBip32Test", "serializationHexFormattingAndSecretRedaction", bip32::serializationHexFormattingAndSecretRedaction),

        // MuSig2Test (8 tests)
        TestCase("MuSig2Test", "unitTwoOfTwoRoundtripAndSecnonceRedaction", musig2::unitTwoOfTwoRoundtripAndSecnonceRedaction),
        TestCase("MuSig2Test", "musig2NOfNFlowsAndKeySorting", musig2::musig2NOfNFlowsAndKeySorting),
        TestCase("MuSig2Test", "musig2Bip32WatchOnlyAggregateKeyTweaking", musig2::musig2Bip32WatchOnlyAggregateKeyTweaking),
        TestCase("MuSig2Test", "musig2DuplicatePublicKeysTweakedAndUntweaked", musig2::musig2DuplicatePublicKeysTweakedAndUntweaked),
        TestCase("MuSig2Test", "musig2CounterNonceGenAndDeterministicSign", musig2::musig2CounterNonceGenAndDeterministicSign),
        TestCase("MuSig2Test", "musig2IdentifiableAbortsKeyBindingAndInfinityFallback", musig2::musig2IdentifiableAbortsKeyBindingAndInfinityFallback),
        TestCase("MuSig2Test", "musig2ValidationSerializationAndEdgeCases", musig2::musig2ValidationSerializationAndEdgeCases),
        TestCase("MuSig2Test", "secNonceSingleUseConsumptionAndCloseSafety", musig2::secNonceSingleUseConsumptionAndCloseSafety),

        // ConformanceTest (all 33 profile.txt fixtures)
        TestCase("ConformanceTest", "allThirtyThreeProfileFixturesMatchZigAndPythonReference", conformance::allThirtyThreeProfileFixturesMatchZigAndPythonReference),
    )

    var passed = 0
    var failed = 0
    for (tc in cases) {
        try {
            tc.run()
            passed++
            println("[PASS] ${tc.suite}.${tc.name}")
        } catch (t: Throwable) {
            failed++
            System.err.println("[FAIL] ${tc.suite}.${tc.name}: ${t::class.qualifiedName}: ${t.message}")
            t.printStackTrace(System.err)
        }
    }

    println("------------------------------------------------------------")
    println("Kotlin schnorr448 test summary: $passed passed, $failed failed (total ${cases.size})")
    if (failed > 0) {
        exitProcess(1)
    }
}
