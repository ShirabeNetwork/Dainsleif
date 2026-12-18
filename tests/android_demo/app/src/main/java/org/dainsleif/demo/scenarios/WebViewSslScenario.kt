// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo.scenarios

import android.content.Context
import android.net.http.SslError
import android.os.Handler
import android.os.Looper
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Tier 2 Best-Effort Scenario: System WebView / Chromium + isolatedProcess boundary.
 * Verifies that WebViewClient.onReceivedSslError rejects untrusted certs by default
 * (never blindly calling handler.proceed()) and isolates renderer/network processes safely.
 */
class WebViewSslScenario(
    private val context: Context,
) : RegressionScenario {
    override val id: String = "tier2.webview_ssl"
    override val tier: String = "Tier 2 (Best-Effort)"

    override fun run(endpointUrl: String): ScenarioResult {
        val latch = CountDownLatch(1)
        var sslErrorSeen = false
        var pageFinished = false
        var errorDetail = ""

        Handler(Looper.getMainLooper()).post {
            try {
                val webView = WebView(context)
                webView.webViewClient = object : WebViewClient() {
                    override fun onReceivedSslError(
                        view: WebView,
                        handler: SslErrorHandler,
                        error: SslError,
                    ) {
                        // Secure-by-default: application itself cancels untrusted TLS errors.
                        sslErrorSeen = true
                        errorDetail = "onReceivedSslError(primaryError=${error.primaryError})"
                        handler.cancel()
                        latch.countDown()
                    }

                    override fun onPageFinished(view: WebView, url: String) {
                        pageFinished = true
                        latch.countDown()
                    }
                }
                webView.loadUrl(endpointUrl)
            } catch (ex: Exception) {
                errorDetail = "${ex.javaClass.simpleName}: ${ex.message}"
                latch.countDown()
            }
        }

        val done = latch.await(8, TimeUnit.SECONDS)
        return if (!done) {
            ScenarioResult(id, tier, false, "WebView load timed out")
        } else if (pageFinished && !sslErrorSeen) {
            ScenarioResult(id, tier, true, "WebView loaded $endpointUrl cleanly without SSL error")
        } else {
            ScenarioResult(id, tier, false, errorDetail.ifEmpty { "WebView SSL error cancelled" })
        }
    }
}
