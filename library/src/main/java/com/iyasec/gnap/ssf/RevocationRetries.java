// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import com.iyasec.gnap.Caught;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * The revocations a receiver could not apply here before the SET carrying
 * them was refused at the redelivery bound. Each is tried again at the
 * polls that follow until it is applied, or until it is older than the
 * session index's absolute lifetime (no session it could reach is left by
 * then). Bounded: at most {@link #MAX} entries, the oldest dropped first,
 * and each poll spends at most {@link #BATCH} entries or {@link #BUDGET_MS}
 * on them, starting where the last poll stopped, so every entry gets a
 * turn. In this process's memory only.
 */
final class RevocationRetries {
    /** At most this many revocations wait to be applied again. */
    static final int MAX = 10_000;
    /** At most this many are tried in one poll. */
    static final int BATCH = 100;
    /** And for at most this long. */
    static final long BUDGET_MS = 2_000;

    /**
     * One revocation: its event type, its subject, the SET it came in, when
     * it was first kept, and the latest creation time of a session it
     * removes ({@code boundMs}).
     */
    record Retry(String eventType, Map<String, String> subject, String jti, long since, long boundMs) {
        String key() {
            return eventType + "\n" + new java.util.TreeMap<>(subject);
        }
    }

    private final LongSupplier clock;
    private final Consumer<String> log;
    /** Insertion order is the turn order: one tried and not applied goes to the back. */
    private final LinkedHashMap<String, Retry> retries = new LinkedHashMap<>();

    RevocationRetries(LongSupplier clock, Consumer<String> log) {
        this.clock = clock;
        this.log = log;
    }

    /** Keeps a revocation; one already kept for the same event and subject is merged with it. */
    void keep(Retry retry) {
        synchronized (retries) {
            Retry before = retries.remove(retry.key());
            // The later bound reaches every session the earlier one did.
            Retry kept = before == null ? retry
                    : new Retry(retry.eventType(), retry.subject(), retry.jti(),
                            Math.min(before.since(), retry.since()), Math.max(before.boundMs(), retry.boundMs()));
            retries.put(kept.key(), kept);
            while (retries.size() > MAX) {
                Iterator<Retry> oldest = retries.values().iterator();
                Retry dropped = oldest.next();
                oldest.remove();
                log.accept("ssf-retry-limit: a revocation (" + dropped.eventType()
                        + ") is dropped from the retry list, which is full");
            }
        }
    }

    /**
     * Tries the kept revocations, at most {@link #BATCH} of them or for at
     * most {@link #BUDGET_MS}, from the front; {@code apply} answers whether
     * one was applied. One applied, or older than {@code keepMs}, is
     * dropped; one that was not goes to the back.
     */
    void apply(long keepMs, Predicate<Retry> apply) {
        long started = clock.getAsLong();
        // Each entry at most once a poll: one sent to the back is not reached again.
        int waiting = size();
        int limit = Math.min(BATCH, waiting);
        int tried = 0;
        for (; tried < limit; tried++) {
            if (tried > 0 && clock.getAsLong() - started >= BUDGET_MS) break;
            Retry retry;
            synchronized (retries) {
                Iterator<Retry> front = retries.values().iterator();
                if (!front.hasNext()) return;
                retry = front.next();
                front.remove();
            }
            boolean done = false;
            try {
                done = clock.getAsLong() - retry.since() >= keepMs;
                if (done) {
                    log.accept("ssf-retry-expired: a revocation (" + retry.eventType()
                            + ") kept for retry is older than the session index's lifetime and is dropped");
                } else {
                    try {
                        done = apply.test(retry);
                    } catch (RuntimeException err) {
                        Caught.warn(err);
                    }
                }
            } finally {
                // Put back whatever happened, an Error included, unless it was applied or expired.
                if (!done) putBack(retry);
            }
        }
        if (tried < waiting) {
            // Once a poll: the rest wait for the next one, from where this stopped.
            log.accept("ssf-retry-budget: " + tried + " of " + waiting + " revocations kept for retry were tried"
                    + " this poll (at most " + BATCH + " or " + BUDGET_MS + " ms); the rest go next");
        }
    }

    /** Sends a revocation not applied to the back; a newer one for the same event and subject, kept meanwhile, is merged with it. */
    private void putBack(Retry retry) {
        synchronized (retries) {
            Retry newer = retries.get(retry.key());
            if (newer == null) {
                retries.put(retry.key(), retry);
            } else {
                retries.remove(retry.key());
                retries.put(retry.key(), new Retry(newer.eventType(), newer.subject(), newer.jti(),
                        Math.min(newer.since(), retry.since()), Math.max(newer.boundMs(), retry.boundMs())));
            }
        }
    }

    int size() {
        synchronized (retries) {
            return retries.size();
        }
    }
}
