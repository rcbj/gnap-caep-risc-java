// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Where a {@link SessionIndex.Index} keeps its entries (docs/token-cache.md).
 * The default is {@link Memory}, private to one receiver. Several receivers
 * (several processes) that share one store see each other's sessions, so a
 * Shared Signals event any of them receives ends the session wherever it was
 * tracked.
 *
 * <p>Keys are {@code <kind>/<slot>}, where the slot is a keyed hash of the
 * local session id, the subject, the email address or the provider session,
 * never the identifier itself. Values are sealed envelopes when the index has
 * a {@link com.iyasec.gnap.CacheKeyProvider}, and plain JSON otherwise.
 */
public interface SessionStore {
    /** The value at a key, or null. */
    String get(String key);

    /** Keep (or replace) the value at a key. */
    void put(String key, String value);

    /** Forget a key. Removing one that is not there is not an error. */
    void remove(String key);

    /**
     * Replaces the value at {@code key} with {@code next} only when it still
     * equals {@code expected} (null: the key is absent). A null {@code next}
     * removes the key. Every change the index makes after a read goes through
     * this, so two writers never lose each other's change.
     *
     * <p>This default reads, compares and writes under this object's monitor:
     * it is atomic within one process only. A shared store should implement
     * it with its own conditional write (a Redis {@code WATCH} or script, a
     * SQL {@code UPDATE ... WHERE value = ?}).
     */
    default boolean compareAndSet(String key, String expected, String next) {
        synchronized (this) {
            if (!Objects.equals(get(key), expected)) return false;
            if (next == null) remove(key);
            else put(key, next);
            return true;
        }
    }

    /**
     * Every key that starts with {@code prefix}. The receiver lists its
     * sessions only at {@link SignalsReceiver#start}, to Add Subject for the
     * people tracked before it started. The default lists none: a shared
     * store's sessions were added by the process that tracked them.
     */
    default List<String> keys(String prefix) {
        return List.of();
    }

    /**
     * The built-in store: a bounded map in this process, every operation
     * (compare-and-set included) atomic under one lock. Each kind of key (the
     * part before the first {@code /}) is bounded on its own, so many sessions
     * never push out the index of the people who hold them: when a kind is
     * full, its oldest key is dropped at the insert.
     */
    final class Memory implements SessionStore {
        private final Map<String, LinkedHashMap<String, String>> kinds = new LinkedHashMap<>();
        private final int max;

        /** 100,000 keys of each kind, the session index's bound before. */
        public Memory() { this(100_000); }

        public Memory(int max) {
            this.max = Math.max(1, max);
        }

        private static String kind(String key) {
            int slash = key.indexOf('/');
            return slash < 0 ? "" : key.substring(0, slash);
        }

        @Override
        public synchronized String get(String key) {
            LinkedHashMap<String, String> entries = kinds.get(kind(key));
            return entries == null ? null : entries.get(key);
        }

        @Override
        public synchronized void put(String key, String value) {
            LinkedHashMap<String, String> entries = kinds.computeIfAbsent(kind(key), k -> new LinkedHashMap<>());
            if (!entries.containsKey(key)) {
                Iterator<String> oldest = entries.keySet().iterator();
                while (entries.size() >= max && oldest.hasNext()) {
                    oldest.next();
                    oldest.remove();
                }
            }
            entries.put(key, value);
        }

        @Override
        public synchronized void remove(String key) {
            LinkedHashMap<String, String> entries = kinds.get(kind(key));
            if (entries != null) entries.remove(key);
        }

        @Override
        public synchronized boolean compareAndSet(String key, String expected, String next) {
            if (!Objects.equals(get(key), expected)) return false;
            if (next == null) remove(key);
            else put(key, next);
            return true;
        }

        @Override
        public synchronized List<String> keys(String prefix) {
            List<String> out = new ArrayList<>();
            for (LinkedHashMap<String, String> entries : kinds.values()) {
                for (String key : entries.keySet()) if (key.startsWith(prefix)) out.add(key);
            }
            return out;
        }

        /** How many keys it holds, of every kind. */
        public synchronized int size() {
            int total = 0;
            for (LinkedHashMap<String, String> entries : kinds.values()) total += entries.size();
            return total;
        }

        @Override
        public synchronized String toString() {
            return "SessionStore.Memory[entries=" + size() + "]";
        }
    }
}
