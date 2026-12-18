// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Minimal in-memory LSPlant hooker trampoline class.
// Compiled into engines/art/lsplant/trampoline_dex.hpp via javac + Android build-tools d8.

package io.dainsleif.art;

public final class DainsleifHookTrampoline {
    private final long cookie;

    public DainsleifHookTrampoline(long cookie) {
        this.cookie = cookie;
    }

    public Object callback(Object[] args) throws Throwable {
        return nativeDispatch(this.cookie, args);
    }

    private static native Object nativeDispatch(long cookie, Object[] args) throws Throwable;
}
