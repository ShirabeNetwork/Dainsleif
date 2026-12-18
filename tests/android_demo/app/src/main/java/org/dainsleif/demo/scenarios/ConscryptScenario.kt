// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Tier 1 Scenario: Standard Android Java HTTPS / Conscrypt (TrustManagerImpl).
 * Verifies Layer 0 system CA / network_security_config and ConscryptAdapter behavior.
 */
class ConscryptScenario : RegressionScenario {
    override val id: String = "tier1.conscrypt"
    override val tier: String = "Tier 1"

    override fun run(endpointUrl: String): ScenarioResult {
        var conn: HttpsURLConnection? = null
        return try {
            conn = URL(endpointUrl).openConnection() as HttpsURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.requestMethod = "GET"
            val code = conn.responseCode
            ScenarioResult(
                scenarioId = id,
                tier = tier,
                passed = code in 200..399,
                detail = "HttpsURLConnection HTTP $code (cipher=${conn.cipherSuite})",
            )
        } catch (ex: Exception) {
            ScenarioResult(
                scenarioId = id,
                tier = tier,
                passed = false,
                detail = "${ex.javaClass.simpleName}: ${ex.message}",
            )
        } finally {
            conn?.disconnect()
        }
    }
}
