// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.demo

import android.os.Bundle
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.dainsleif.embedded.DainsleifEmbedded

/**
 * Minimal neutral diagnostic host activity for the Dainsleif Android Regression Matrix.
 */
class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val statusText = try {
            DainsleifEmbedded.loadLibraries()
            val state = DainsleifEmbedded.nativeGetState()
            val diag = DainsleifEmbedded.nativeGetDiagnosticsJson()
            "Dainsleif Regression Demo\nState code: $state\nDiagnostics:\n$diag"
        } catch (ex: Throwable) {
            "Dainsleif native loader unavailable: ${ex.javaClass.simpleName}: ${ex.message}"
        }

        val tv = TextView(this).apply {
            text = statusText
            setPadding(32, 32, 32, 32)
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(tv)
        }
        setContentView(ScrollView(this).apply { addView(container) })
    }
}
