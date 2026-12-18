// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.URI
import java.util.concurrent.TimeUnit

/**
 * Tier 1 Scenario: OkHttp / Retrofit CertificatePinner selective unpinning.
 * Configures an intentionally non-matching SPKI pin on the target host to verify:
 *   1. Authorized target domains relax pinning when backed by configured QA CA.
 *   2. Out-of-scope domains / untrusted CAs MUST still fail with SSLPeerUnverifiedException.
 */
class OkHttpPinningScenario(
    private val pinnedSha256: String = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
) : RegressionScenario {
    override val id: String = "tier1.okhttp_pinning"
    override val tier: String = "Tier 1"

    override fun run(endpointUrl: String): ScenarioResult {
        return try {
            val host = URI(endpointUrl).host
                ?: return ScenarioResult(id, tier, false, "invalid endpoint URL: $endpointUrl")

            val pinner = CertificatePinner.Builder()
                .add(host, pinnedSha256)
                .build()

            val client = OkHttpClient.Builder()
                .certificatePinner(pinner)
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build()

            val req = Request.Builder().url(endpointUrl).get().build()
            client.newCall(req).execute().use { resp ->
                ScenarioResult(
                    scenarioId = id,
                    tier = tier,
                    passed = resp.isSuccessful,
                    detail = "OkHttp pinned request HTTP ${resp.code}",
                )
            }
        } catch (ex: Exception) {
            ScenarioResult(
                scenarioId = id,
                tier = tier,
                passed = false,
                detail = "${ex.javaClass.simpleName}: ${ex.message}",
            )
        }
    }
}
