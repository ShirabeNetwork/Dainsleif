// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

import android.content.Context
import org.chromium.net.CronetEngine
import org.chromium.net.CronetException
import org.chromium.net.UrlRequest
import org.chromium.net.UrlResponseInfo
import java.net.URI
import java.nio.ByteBuffer
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Tier 1 Scenario: Official Maven `cronet-embedded` (`libcronet.so`) with PKP pins.
 * Exercises both Java `org.chromium.net.X509Util` / `addPublicKeyPins` and lazy-loaded
 * `libcronet.so` BoringSSL native foundation.
 */
class CronetOfficialScenario(
    private val context: Context,
) : RegressionScenario {
    override val id: String = "tier1.cronet_official"
    override val tier: String = "Tier 1"

    override fun run(endpointUrl: String): ScenarioResult {
        val executor = Executors.newSingleThreadExecutor()
        var engine: CronetEngine? = null
        return try {
            val host = URI(endpointUrl).host
                ?: return ScenarioResult(id, tier, false, "invalid endpoint URL: $endpointUrl")

            val futureExpiry = Date(System.currentTimeMillis() + 86_400_000L * 365L)
            engine = CronetEngine.Builder(context)
                .enablePublicKeyPinningBypassForLocalTrustAnchors(false)
                .addPublicKeyPins(
                    host,
                    setOf("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                    false,
                    futureExpiry,
                )
                .build()

            val latch = CountDownLatch(1)
            var statusCode = -1
            var failureMsg: String? = null

            val callback = object : UrlRequest.Callback() {
                override fun onRedirectReceived(
                    request: UrlRequest,
                    info: UrlResponseInfo,
                    newLocationUrl: String,
                ) {
                    request.followRedirect()
                }

                override fun onResponseStarted(request: UrlRequest, info: UrlResponseInfo) {
                    statusCode = info.httpStatusCode
                    request.read(ByteBuffer.allocateDirect(4096))
                }

                override fun onReadCompleted(
                    request: UrlRequest,
                    info: UrlResponseInfo,
                    byteBuffer: ByteBuffer,
                ) {
                    byteBuffer.clear()
                    request.read(byteBuffer)
                }

                override fun onSucceeded(request: UrlRequest, info: UrlResponseInfo) {
                    latch.countDown()
                }

                override fun onFailed(
                    request: UrlRequest,
                    info: UrlResponseInfo?,
                    error: CronetException,
                ) {
                    failureMsg = "${error.javaClass.simpleName}: ${error.message}"
                    latch.countDown()
                }
            }

            engine.newUrlRequestBuilder(endpointUrl, callback, executor).build().start()
            val completed = latch.await(8, TimeUnit.SECONDS)
            if (!completed) {
                ScenarioResult(id, tier, false, "Cronet request timed out")
            } else if (failureMsg != null) {
                ScenarioResult(id, tier, false, failureMsg!!)
            } else {
                ScenarioResult(
                    scenarioId = id,
                    tier = tier,
                    passed = statusCode in 200..399,
                    detail = "Official Cronet HTTP $statusCode",
                )
            }
        } catch (ex: Exception) {
            ScenarioResult(id, tier, false, "${ex.javaClass.simpleName}: ${ex.message}")
        } finally {
            engine?.shutdown()
            executor.shutdownNow()
        }
    }
}
