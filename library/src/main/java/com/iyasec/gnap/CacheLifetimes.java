// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

/**
 * How long a cached entry lives (docs/token-cache.md): an idle timeout and an
 * absolute lifetime, each in seconds, 0 turning that one off. They are
 * checked when an entry is read; nothing runs on a timer. An entry carries
 * its {@code createdAt} and {@code lastUsedAt} (milliseconds) inside its
 * sealed plaintext, and {@code lastUsedAt} is written back at most once a
 * minute ({@link #due}).
 */
public final class CacheLifetimes {
    /** {@code tokenCache.idleTimeoutSec}'s default: 24 hours. */
    public static final long DEFAULT_IDLE_SEC = 86_400;
    /** {@code tokenCache.absoluteLifetimeSec}'s default: 30 days. */
    public static final long DEFAULT_ABSOLUTE_SEC = 2_592_000;
    /** The shortest interval between two write-backs of {@code lastUsedAt}. */
    public static final long TOUCH_MS = 60_000;

    public final long idleSec;
    public final long absoluteSec;

    public CacheLifetimes(long idleSec, long absoluteSec) {
        if (idleSec < 0 || absoluteSec < 0) {
            throw new GnapError("config", "a token cache lifetime is a number of seconds, 0 or more");
        }
        this.idleSec = idleSec;
        this.absoluteSec = absoluteSec;
    }

    /** 24 hours idle, 30 days absolute. */
    public static CacheLifetimes defaults() {
        return new CacheLifetimes(DEFAULT_IDLE_SEC, DEFAULT_ABSOLUTE_SEC);
    }

    /**
     * Whether an entry made at {@code createdAt} and last used at
     * {@code lastUsedAt} has expired at {@code now}. A time of 0 or less is
     * unknown (an entry written without it) and is not measured, so such an
     * entry is not deleted, out of a revocation's reach, as if expired.
     */
    public boolean expired(long createdAt, long lastUsedAt, long now) {
        if (absoluteSec > 0 && createdAt > 0 && now - createdAt >= absoluteSec * 1000) return true;
        return idleSec > 0 && lastUsedAt > 0 && now - lastUsedAt >= idleSec * 1000;
    }

    /** Whether {@code lastUsedAt} is old enough to be written back. */
    public boolean due(long lastUsedAt, long now) {
        return idleSec > 0 && now - lastUsedAt >= TOUCH_MS;
    }

    @Override
    public String toString() {
        return "CacheLifetimes[idleSec=" + idleSec + ", absoluteSec=" + absoluteSec + "]";
    }
}
