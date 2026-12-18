// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.dainsleif.demo.scenarios.ConscryptScenario
import org.dainsleif.demo.scenarios.CronetOfficialScenario
import org.dainsleif.demo.scenarios.FlutterBoringSslScenario
import org.dainsleif.demo.scenarios.OkHttpPinningScenario
import org.dainsleif.demo.scenarios.WebViewSslScenario
import org.dainsleif.embedded.DainsleifEmbedded
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Automated Android x86_64 AVD / arm64-v8a Regression Matrix for Dainsleif.
 *
 * Covers:
 *   - Shared libdainsleif_core.so + libdainsleif_embedded.so loading & 16 KB ELF runtime stability
 *   - Secure-by-default config validation (rejecting trust_all / wildcard packages)
 *   - Tier 1 Scenarios: Conscrypt, OkHttp CertificatePinner, Official Cronet
 *   - Tier 2 Scenarios: Flutter BoringSSL safe degradation, WebView SSL isolation
 *   - Emergency rollback / kill-switch cleanup
 */
@RunWith(AndroidJUnit4::class)
class DainsleifRegressionMatrixTest {
    private val testCaSha256 =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    @Before
    fun setUp() {
        DainsleifEmbedded.loadLibraries()
        DainsleifEmbedded.nativeRollback()
    }

    @After
    fun tearDown() {
        DainsleifEmbedded.nativeRollback()
    }

    @Test
    fun nativeCoreRejectsGlobalTrustAllPolicy() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val forbiddenJson = """
            {
              "schema_version": 1,
              "enabled": true,
              "trust_all": true,
              "targets": []
            }
        """.trimIndent()

        val rc = DainsleifEmbedded.nativeInitFromJson(ctx.packageName, forbiddenJson, true)
        assertNotEquals("global trust_all must be rejected by libdainsleif_core", 0, rc)
    }

    @Test
    fun embeddedLoaderInitializesDiagnosticsAndRollsBackCleanly() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val validJson = """
            {
              "schema_version": 1,
              "enabled": true,
              "deployment_mode": "non_root_embedded",
              "log_level": "info",
              "targets": [
                {
                  "package_name": "${ctx.packageName}",
                  "allowed_domains": ["api.dainsleif.local"],
                  "trusted_cas": [{"label": "AvdTestCa", "sha256_der_hex": "$testCaSha256"}],
                  "allow_pin_relaxation": true,
                  "enable_native_tls_hooks": true,
                  "enable_art_hooks": true,
                  "enable_tier2_adapters": true
                }
              ]
            }
        """.trimIndent()

        val rc = DainsleifEmbedded.nativeInitFromJson(ctx.packageName, validJson, true)
        assertEquals("valid embedded config should initialize cleanly", 0, rc)

        val diag = DainsleifEmbedded.nativeGetDiagnosticsJson()
        assertTrue("diagnostics should report non_root_embedded", diag.contains("non_root_embedded"))
        assertTrue(
            "diagnostics should record Layer 0 NSC",
            diag.contains("NetworkSecurityConfigInjected"),
        )

        DainsleifEmbedded.nativeRollback()
        // LifecycleState::RolledBack == 5
        assertEquals(5, DainsleifEmbedded.nativeGetState())
    }

    @Test
    fun regressionScenarioMatrixInstantiatesAndEnforcesDefaultSecurity() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val unreachableEndpoint = "https://untrusted.invalid.dainsleif.local:8443/"

        // Tier 1 scenarios must fail closed when no authorized server/CA matches.
        assertFalse(ConscryptScenario().run(unreachableEndpoint).passed)
        assertFalse(OkHttpPinningScenario().run(unreachableEndpoint).passed)
        assertFalse(CronetOfficialScenario(ctx).run(unreachableEndpoint).passed)

        // Tier 2 Flutter degrades safely without crashing when libflutter.so is absent.
        assertTrue(FlutterBoringSslScenario().run(unreachableEndpoint).passed)

        // Tier 2 WebView fails closed on untrusted/unreachable endpoint without blind proceed().
        assertFalse(WebViewSslScenario(ctx).run(unreachableEndpoint).passed)
    }
}
