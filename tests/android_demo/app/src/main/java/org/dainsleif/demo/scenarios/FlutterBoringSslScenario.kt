// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

import android.os.Build
import org.dainsleif.embedded.DainsleifEmbedded

/**
 * Tier 2 Best-Effort Scenario: Flutter (`libflutter.so` BoringSSL ARM64 pattern matching).
 * Verifies ABI capability gating (ARM64-first; safely degrades without crash on x86_64 AVD
 * or when `libflutter.so` is absent).
 */
class FlutterBoringSslScenario : RegressionScenario {
    override val id: String = "tier2.flutter_boringssl"
    override val tier: String = "Tier 2 (Best-Effort)"

    override fun run(endpointUrl: String): ScenarioResult {
        val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"
        val diagJson = try {
            DainsleifEmbedded.nativeGetDiagnosticsJson()
        } catch (ex: UnsatisfiedLinkError) {
            return ScenarioResult(id, tier, false, "libdainsleif_embedded not loaded: ${ex.message}")
        }

        val flutterPresent = try {
            System.loadLibrary("flutter")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }

        return if (!flutterPresent) {
            ScenarioResult(
                scenarioId = id,
                tier = tier,
                passed = diagJson.isNotEmpty(),
                detail = "libflutter.so absent on ABI=$abi; safe skip verified (no crash)",
            )
        } else {
            ScenarioResult(
                scenarioId = id,
                tier = tier,
                passed = diagJson.contains("adapter.flutter"),
                detail = "libflutter.so detected on ABI=$abi; adapter status recorded in diagnostics",
            )
        }
    }
}
