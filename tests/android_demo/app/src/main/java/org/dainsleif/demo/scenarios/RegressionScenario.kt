// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

/** Outcome of a single TLS trust-policy regression probe. */
data class ScenarioResult(
    val scenarioId: String,
    val tier: String,
    val passed: Boolean,
    val detail: String,
)

/** Common contract for Android TLS backend regression scenarios. */
interface RegressionScenario {
    val id: String
    val tier: String

    fun run(endpointUrl: String): ScenarioResult
}
