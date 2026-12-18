// SPDX-License-Identifier: GPL-3.0-or-later
package org.dainsleif.embedded;

/**
 * JNI bridge matching exported symbols in loaders/dainsleif-embedded/embedded_jni_entry.cpp.
 * Used by both Non-Root patched apps and the Dainsleif Android Regression Demo App.
 */
public final class DainsleifEmbedded {
    private static volatile boolean sLoaded = false;

    private DainsleifEmbedded() {}

    public static synchronized void loadLibraries() {
        if (sLoaded) {
            return;
        }
        System.loadLibrary("dainsleif_core");
        System.loadLibrary("dainsleif_embedded");
        sLoaded = true;
    }

    public static native int nativeInitFromJson(
            String packageName, String configJson, boolean hasNetworkSecurityConfig);

    public static native int nativeInitFromDir(
            String packageName, String configDir, boolean hasNetworkSecurityConfig);

    public static native void nativeDisable();

    public static native void nativeRollback();

    public static native int nativeGetState();

    public static native String nativeGetDiagnosticsJson();
}
