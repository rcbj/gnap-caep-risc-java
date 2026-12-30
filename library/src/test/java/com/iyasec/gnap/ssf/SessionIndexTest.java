// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import com.iyasec.gnap.CacheKeyProvider;
import com.iyasec.gnap.CacheLifetimes;
import com.iyasec.gnap.CacheSeal;
import com.iyasec.gnap.GnapError;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The session index over a store: sealed, hashed, lifetimes at read, and two indexes over one store. */
class SessionIndexTest {
    private static byte[] key(int fill) {
        byte[] out = new byte[32];
        Arrays.fill(out, (byte) fill);
        return out;
    }

    private static CacheKeyProvider shared() {
        return CacheKeyProvider.of(Map.of("k1", key(1)), "k1", key(2));
    }

    /** A store that only records, to see what an application's store is given. */
    static final class Recording implements SessionStore {
        final SessionStore.Memory inner = new SessionStore.Memory();
        @Override public String get(String key) { return inner.get(key); }
        @Override public void put(String key, String value) { inner.put(key, value); }
        @Override public void remove(String key) { inner.remove(key); }
        @Override public List<String> keys(String prefix) { return inner.keys(prefix); }
        String everything() {
            StringBuilder out = new StringBuilder();
            for (String key : inner.keys("")) out.append(key).append('=').append(inner.get(key)).append('\n');
            return out.toString();
        }
    }

    @Test
    void theStoreHoldsNoIdentifierAndNoPlaintext() {
        Recording store = new Recording();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        index.add(new SessionIndex.Tracked("cookie-abc", "urn:uuid:ada", "Ada@Example.com", "sid-777", null));
        String all = store.everything();
        for (String secret : List.of("cookie-abc", "urn:uuid:ada", "ada@example.com", "Ada@Example.com", "sid-777")) {
            assertFalse(all.contains(secret), secret + " in " + all);
        }
        assertEquals(4, store.inner.size());
        assertTrue(all.contains("\"v\":1"));
        assertEquals(List.of("cookie-abc"), index.byEmail("ADA@example.com"));
        assertEquals(List.of("cookie-abc"), index.byIdpSession("sid-777"));
        assertEquals("ada@example.com", index.get("cookie-abc").email);
        index.remove("cookie-abc");
        assertEquals(0, store.inner.size(), "removing the session empties every list");
    }

    @Test
    void twoIndexesOverOneStoreSeeEachOther() {
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index one = new SessionIndex.Index(store, shared());
        SessionIndex.Index two = new SessionIndex.Index(store, shared());
        one.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        two.add(new SessionIndex.Tracked("s2", "ada", null, null, null));
        assertEquals(List.of("s1", "s2"), one.byPerson("ada"));
        two.remove("s1");
        assertNull(one.get("s1"));
        assertEquals(List.of("s2"), one.byPerson("ada"));
        // Re-tracking a session under another person moves it.
        one.add(new SessionIndex.Tracked("s2", "bob", null, null, null));
        assertTrue(two.byPerson("ada").isEmpty());
        assertEquals(List.of("s2"), two.byPerson("bob"));
    }

    @Test
    void anEntryThatDoesNotOpenIsNoSessionAndIsDeleted() {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = shared();
        SessionIndex.Index index = new SessionIndex.Index(store, keys);
        String slot = CacheSeal.slot(keys, SessionIndex.SESSION, "legacy");
        store.put("session/" + slot, "{\"localId\":\"legacy\",\"person\":\"ada\"}");
        assertNull(index.get("legacy"));
        assertNull(store.get("session/" + slot));
        SessionIndex.Index other = new SessionIndex.Index(store, CacheKeyProvider.random());
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        assertNull(other.get("s1"), "another key");
    }

    @Test
    void aProcessWithoutTheNewKeyKeepsTheEntriesItCannotOpen() {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("k1", key(1), "k2", key(3)), "k2", key(2));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("k1", key(1)), "k1", key(2));
        SessionIndex.Index first = new SessionIndex.Index(store, rotated);
        SessionIndex.Index second = new SessionIndex.Index(store, behind);
        first.add(new SessionIndex.Tracked("s1", "ada", "ada@example.com", "sid-1", null));
        int held = store.size();
        assertNull(second.get("s1"), "not available to the process without k2");
        assertTrue(second.byPerson("ada").isEmpty());
        second.touch("s1");
        assertEquals(held, store.size(), "and nothing was deleted");
        assertNotNull(first.get("s1"), "the first process still reads it");
        assertEquals(List.of("s1"), first.byPerson("ada"));
        // A list it cannot open refuses the add, retryably, and leaves nothing half-written:
        // the person list for zed is written first and taken out again when the sid list refuses.
        GnapError refused = assertThrows(GnapError.class,
                () -> second.add(new SessionIndex.Tracked("s2", "zed", null, "sid-1", null)));
        assertTrue(refused.getMessage().contains("try again"), refused.getMessage());
        assertEquals("cache", refused.code);
        assertEquals(held, store.size(), "no session and no list entry was left behind");
        assertNull(first.get("s2"));
        assertTrue(first.byPerson("zed").isEmpty());
        assertEquals(List.of("s1"), first.byPerson("ada"));
        assertEquals(List.of("s1"), first.byIdpSession("sid-1"));
        // Removing a session whose lists it cannot open deletes the session and returns normally.
        first.add(new SessionIndex.Tracked("s3", "ada", null, null, null));
        second.remove("s3");
        assertNull(first.get("s3"));
        assertEquals(List.of("s1"), first.byPerson("ada"), "the stale name is pruned by a process that can open the list");
    }

    @Test
    void aProviderThatThrowsDeletesNothing() {
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index good = new SessionIndex.Index(store, shared());
        good.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        CacheKeyProvider failing = new CacheKeyProvider() {
            @Override public CacheKey current() { return shared().current(); }
            @Override public javax.crypto.SecretKey byId(String kid) { throw new IllegalStateException("the KMS did not answer"); }
            @Override public javax.crypto.SecretKey indexKey() { return shared().indexKey(); }
        };
        SessionIndex.Index down = new SessionIndex.Index(store, failing);
        int held = store.size();
        assertThrows(IllegalStateException.class, () -> down.get("s1"));
        assertThrows(IllegalStateException.class, () -> down.byPerson("ada"));
        assertEquals(held, store.size());
        assertNotNull(good.get("s1"));
    }

    /** A store that runs a hook before each compare-and-set, by key. */
    static class Hooked implements SessionStore {
        final SessionStore.Memory inner = new SessionStore.Memory();
        volatile java.util.function.BiPredicate<String, String> beforeCas = (key, next) -> true;
        @Override public String get(String key) { return inner.get(key); }
        @Override public void put(String key, String value) { inner.put(key, value); }
        @Override public void remove(String key) { inner.remove(key); }
        @Override public List<String> keys(String prefix) { return inner.keys(prefix); }
        @Override public boolean compareAndSet(String key, String expected, String next) {
            if (!beforeCas.test(key, next)) return false;
            return inner.compareAndSet(key, expected, next);
        }
    }

    /**
     * Without a key provider the values are plain JSON, so a list written
     * again with the same names would be the same bytes. A lookup that read
     * the list before an add stored its session, and pruned the new name as
     * stale, must not win its compare-and-set after the add wrote the list
     * again: the revision in every list value makes that write differ.
     */
    @Test
    void aPruneInterleavedWithAnAddOverAPlainStoreKeepsTheNewName() throws Exception {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, null);
        java.util.concurrent.CountDownLatch listed = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch lookupAtCas = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch addDone = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger addCas = new java.util.concurrent.atomic.AtomicInteger();
        Thread[] adder = new Thread[1];
        Thread[] looker = new Thread[1];
        store.beforeCas = (key, next) -> {
            try {
                if (Thread.currentThread() == adder[0]) {
                    int n = addCas.incrementAndGet();
                    if (key.startsWith("session/")) assertTrue(lookupAtCas.await(10, TimeUnit.SECONDS));
                    return true;
                }
                if (Thread.currentThread() == looker[0] && key.startsWith("person/")) {
                    lookupAtCas.countDown();
                    assertTrue(addDone.await(10, TimeUnit.SECONDS));
                }
                return true;
            } catch (InterruptedException err) {
                throw new IllegalStateException(err);
            }
        };
        java.util.concurrent.atomic.AtomicReference<Throwable> failed = new java.util.concurrent.atomic.AtomicReference<>();
        adder[0] = new Thread(() -> {
            try {
                index.add(new SessionIndex.Tracked("s-new", "ada", null, null, null));
            } catch (Throwable err) {
                failed.set(err);
            } finally {
                addDone.countDown();
            }
        });
        looker[0] = new Thread(() -> {
            try {
                // Starts once the add has listed the name and not yet stored the session.
                while (store.inner.keys("person/").isEmpty()) Thread.onSpinWait();
                index.byPerson("ada");
            } catch (Throwable err) {
                failed.set(err);
            }
        });
        // The look-up must reach its compare-and-set before the add stores the session.
        looker[0].start();
        adder[0].start();
        adder[0].join(20_000);
        looker[0].join(20_000);
        assertNull(failed.get(), String.valueOf(failed.get()));
        store.beforeCas = (key, next) -> true;
        assertNotNull(index.get("s-new"));
        assertEquals(List.of("s-new"), index.byPerson("ada"), "the new session stays listed");
    }

    @Test
    void aStoreTooContendedForTheListsRefusesTheAddAndLeavesNothing() {
        Hooked store = new Hooked();
        store.beforeCas = (key, next) -> !key.startsWith("sid/");
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        GnapError refused = assertThrows(GnapError.class,
                () -> index.add(new SessionIndex.Tracked("s1", "ada", "ada@example.com", "sid-1", null)));
        assertTrue(refused.getMessage().contains("try again"), refused.getMessage());
        assertEquals("cache", refused.code);
        assertEquals(0, store.inner.size(), "the person and email names were taken back out, and no session was stored");
    }

    /**
     * The lists are written again after the session is stored, because a
     * lookup may have pruned a name in between. When that write fails the
     * session might be unlisted, out of reach of any revocation: it is not
     * kept, and the add fails retryably.
     */
    @Test
    void aSessionWhoseListsCannotBeWrittenAgainIsNotKept() {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        java.util.concurrent.atomic.AtomicBoolean stored = new java.util.concurrent.atomic.AtomicBoolean();
        store.beforeCas = (key, next) -> {
            if (key.startsWith("session/")) {
                stored.set(next != null);
                return true;
            }
            return !stored.get();
        };
        GnapError refused = assertThrows(GnapError.class,
                () -> index.add(new SessionIndex.Tracked("s1", "ada", null, "sid-1", null)));
        assertTrue(refused.getMessage().contains("try again"), refused.getMessage());
        assertEquals("cache", refused.code);
        store.beforeCas = (key, next) -> true;
        assertNull(index.get("s1"), "the session is not kept");
        assertTrue(index.byPerson("ada").isEmpty());
        assertTrue(index.byIdpSession("sid-1").isEmpty());
        assertTrue(store.inner.keys("session/").isEmpty());
        index.add(new SessionIndex.Tracked("s1", "ada", null, "sid-1", null));
        assertEquals(List.of("s1"), index.byPerson("ada"), "a retry tracks it");
    }

    /**
     * A failed add takes out only names that belong to its own session. When
     * another writer's session of the same local id stands in the slot by the
     * time the add gives up, the names stay for that session.
     */
    @Test
    void aFailedAddLeavesTheNamesWhenAnotherSessionStandsInTheSlot() {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        String sessionKey = store.inner.keys("session/").get(0);
        String theirs = store.inner.get(sessionKey);
        String emailList = "email/" + CacheSeal.slot(shared(), SessionIndex.EMAIL, "ada@example.com");
        java.util.concurrent.atomic.AtomicBoolean stored = new java.util.concurrent.atomic.AtomicBoolean();
        store.beforeCas = (key, next) -> {
            if (key.startsWith("session/")) {
                stored.set(next != null);
                return true;
            }
            if (!stored.get()) return true;
            // Another writer stores its own session of s1, then this list write fails.
            store.inner.put(sessionKey, theirs);
            return false;
        };
        GnapError refused = assertThrows(GnapError.class,
                () -> index.add(new SessionIndex.Tracked("s1", "ada", "ada@example.com", null, null)));
        assertEquals("cache", refused.code);
        store.beforeCas = (key, next) -> true;
        assertEquals(theirs, store.inner.get(sessionKey), "the other writer's session stands");
        assertNotNull(store.inner.get(emailList), "the name this add listed is left");
        assertEquals(List.of("s1"), index.byPerson("ada"));
    }

    /**
     * When the delete of a session whose lists could not be written again
     * throws, the session stays in the slot, and so do its names: a
     * revocation naming the person or the email still finds it and ends it.
     */
    @Test
    void aSessionLeftInTheSlotByAFailedAddIsStillFoundByItsNamesAndRevoked() {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        String emailList = "email/" + CacheSeal.slot(shared(), SessionIndex.EMAIL, "ada@example.com");
        java.util.concurrent.atomic.AtomicBoolean stored = new java.util.concurrent.atomic.AtomicBoolean();
        store.beforeCas = (key, next) -> {
            if (key.startsWith("session/")) {
                if (next == null) throw new IllegalStateException("the session store is down");
                stored.set(true);
                return true;
            }
            return !stored.get() || key.equals(emailList);
        };
        GnapError refused = assertThrows(GnapError.class,
                () -> index.add(new SessionIndex.Tracked("s1", "ada", "ada@example.com", null, null)));
        assertEquals("cache", refused.code);
        store.beforeCas = (key, next) -> true;
        assertNotNull(index.get("s1"), "the session is left in the slot");
        assertNotNull(store.inner.get(emailList), "its names are kept");
        assertEquals(List.of("s1"), index.byEmail("ada@example.com"));
        assertEquals(List.of("s1"), index.byPerson("ada"));
        // A revocation naming the person ends what it finds.
        for (String id : index.byPerson("ada")) index.remove(id);
        assertNull(index.get("s1"));
        assertTrue(store.inner.keys("session/").isEmpty(), "the revoked session is gone");
        assertTrue(index.byEmail("ada@example.com").isEmpty(), "and no name reaches it");
    }

    @Test
    void aSessionSlotTooContendedToWriteLeavesNothing() {
        Hooked store = new Hooked();
        store.beforeCas = (key, next) -> !key.startsWith("session/");
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        GnapError refused = assertThrows(GnapError.class,
                () -> index.add(new SessionIndex.Tracked("s1", "ada", "ada@example.com", "sid-1", null)));
        assertEquals("cache", refused.code);
        assertEquals(0, store.inner.size(), "with no session in the slot its names are taken out");
    }

    @Test
    void anOldNameThatCannotBeRemovedDoesNotFailARetrack() {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        index.add(new SessionIndex.Tracked("s1", "ada", null, "sid-1", null));
        String adaList = "person/" + CacheSeal.slot(shared(), SessionIndex.PERSON, "ada");
        store.beforeCas = (key, next) -> !key.equals(adaList);
        index.add(new SessionIndex.Tracked("s1", "bob", null, "sid-1", null));
        store.beforeCas = (key, next) -> true;
        assertEquals("bob", index.get("s1").person);
        assertEquals(List.of("s1"), index.byPerson("bob"));
        assertEquals(List.of("s1"), index.byIdpSession("sid-1"));
        assertTrue(index.byPerson("ada").isEmpty(), "the old name is pruned by the lookup");
    }

    @Test
    void removeReturnsWhenAListCannotBeUpdated() {
        Hooked store = new Hooked();
        SessionIndex.Index index = new SessionIndex.Index(store, shared());
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        store.beforeCas = (key, next) -> {
            if (key.startsWith("session/")) return true;
            throw new IllegalStateException("the list store is down");
        };
        index.remove("s1");
        store.beforeCas = (key, next) -> true;
        assertNull(index.get("s1"));
        assertTrue(index.byPerson("ada").isEmpty());
    }

    @Test
    void withoutAProviderTheStoreWorksAsBeforeInPlainJson() {
        Recording store = new Recording();
        SessionIndex.Index index = new SessionIndex.Index(store, null);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        assertEquals(List.of("s1"), index.byPerson("ada"));
        assertTrue(store.everything().contains("\"localId\":\"s1\""));
        assertFalse(store.everything().contains("session/s1"), "the slot is still a hash");
    }

    /**
     * An entry written without a creation time is stamped when this index
     * first reads it, and expires a lifetime after that; its creation time
     * stays unknown, so a late revocation still covers it.
     */
    @Test
    void anEntryWithoutACreationTimeExpiresALifetimeAfterItIsFirstSeen() {
        AtomicLong now = new AtomicLong(1_000_000);
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index index = new SessionIndex.Index(store, null, new CacheLifetimes(0, 3600));
        index.clock(now::get);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        String key = store.keys("session/").get(0);
        String written = store.get(key);
        String legacy = written.replaceAll(",?\"createdAt\":\\d+", "").replaceAll(",?\"lastUsedAt\":\\d+", "");
        assertFalse(legacy.contains("createdAt"), legacy);
        store.put(key, legacy);

        now.set(50_000_000);
        assertNotNull(index.get("s1"), "first seen now");
        assertTrue(store.get(key).contains("\"firstSeenAt\":50000000"), store.get(key));
        assertNull(index.createdAt("s1"), "its creation time stays unknown, for a late revocation");
        assertEquals(List.of("s1"), index.byPerson("ada"));
        now.set(50_000_000 + 3_599_999);
        assertNotNull(index.get("s1"));
        now.set(50_000_000 + 3_600_000);
        assertNull(index.get("s1"), "a lifetime after it was first seen");
        assertTrue(store.keys("session/").isEmpty());
    }

    @Test
    void touchStampsWhenAnEntryWithoutACreationTimeWasFirstSeen() {
        AtomicLong now = new AtomicLong(1_000_000);
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index index = new SessionIndex.Index(store, null, new CacheLifetimes(600, 3600));
        index.clock(now::get);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        String key = store.keys("session/").get(0);
        store.put(key, store.get(key).replaceAll(",?\"createdAt\":\\d+", "").replaceAll(",?\"lastUsedAt\":\\d+", ""));
        now.set(7_000_000);
        index.touch("s1");
        assertTrue(store.get(key).contains("\"firstSeenAt\":7000000"), store.get(key));
        assertNotNull(index.markerOf("s1"), "the marker is kept");
    }

    /** A late revocation, bounded before an entry was first seen, still removes one of unknown creation time. */
    @Test
    void aLateRevocationStillCoversAnEntryOfUnknownCreationTime() {
        AtomicLong now = new AtomicLong(1_000_000);
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index index = new SessionIndex.Index(store, null);
        index.clock(now::get);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        String key = store.keys("session/").get(0);
        store.put(key, store.get(key).replaceAll(",?\"createdAt\":\\d+", "").replaceAll(",?\"lastUsedAt\":\\d+", ""));
        now.set(90_000_000);
        assertNotNull(index.get("s1"));
        long bound = 2_000_000;
        Long created = index.createdAt("s1");
        assertTrue(created == null || created <= bound, "covered by a revocation bounded at " + bound);
        assertNull(created);
    }

    @Test
    void lifetimesAreCheckedAtReadAndTouchWritesAtMostOnceAMinute() {
        AtomicLong now = new AtomicLong(1_000_000);
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index index = new SessionIndex.Index(store, shared(), new CacheLifetimes(600, 3600));
        index.clock(now::get);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        String slot = CacheSeal.slot(shared(), SessionIndex.SESSION, "s1");
        String first = store.get("session/" + slot);
        now.addAndGet(30_000);
        index.touch("s1");
        assertEquals(first, store.get("session/" + slot), "no write-back within a minute");
        now.addAndGet(40_000);
        index.touch("s1");
        assertFalse(first.equals(store.get("session/" + slot)), "written back after a minute");
        now.addAndGet(599_000);
        assertNotNull(index.get("s1"), "touched 599 s ago: still live");
        now.addAndGet(1_000);
        assertNull(index.get("s1"), "idle for 600 s");
        assertNull(store.get("session/" + slot), "and deleted");
        assertTrue(index.byPerson("ada").isEmpty());

        index.add(new SessionIndex.Tracked("s2", "ada", null, null, null));
        for (int i = 0; i < 8; i++) {
            now.addAndGet(500_000);
            index.touch("s2");
        }
        assertNull(index.get("s2"), "past the absolute lifetime however recently used");
    }

    @Test
    void theReceiversDefaultIndexHasNoIdleTimeout() {
        // A creation time of 0 would be an unknown one, which is not measured.
        long start = 1_000;
        AtomicLong now = new AtomicLong(start);
        SessionIndex.Memory index = new SessionIndex.Memory();
        index.clock(now::get);
        index.add(new SessionIndex.Tracked("s1", "ada", null, null, null));
        now.set(start + 29L * 86_400_000);
        assertNotNull(index.get("s1"));
        now.set(start + 30L * 86_400_000);
        assertNull(index.get("s1"));
        index.add(new SessionIndex.Tracked("s2", "ada", null, null, now.get() + 5));
        now.addAndGet(5);
        assertNull(index.get("s2"), "its own expiresAt still ends it");
    }

    @Test
    void theDefaultStoreCompareAndSetIsAtomic() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            for (int round = 0; round < 20; round++) {
                store.put("k/x", "0");
                CyclicBarrier barrier = new CyclicBarrier(8);
                AtomicInteger won = new AtomicInteger();
                List<Future<Object>> futures = new ArrayList<>();
                for (int t = 0; t < 8; t++) {
                    int me = t;
                    futures.add(pool.submit((Callable<Object>) () -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        if (store.compareAndSet("k/x", "0", "t" + me)) won.incrementAndGet();
                        return null;
                    }));
                }
                for (Future<Object> future : futures) future.get(30, TimeUnit.SECONDS);
                assertEquals(1, won.get(), "round " + round);
            }
            assertTrue(store.compareAndSet("k/x", store.get("k/x"), null));
            assertNull(store.get("k/x"));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void manyWritersOnTwoIndexesOverOneStoreLoseNoSession() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        SessionIndex.Index one = new SessionIndex.Index(store, shared());
        SessionIndex.Index two = new SessionIndex.Index(store, shared());
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            for (int round = 0; round < 5; round++) {
                CyclicBarrier barrier = new CyclicBarrier(8);
                List<Future<Object>> futures = new ArrayList<>();
                int r = round;
                for (int t = 0; t < 8; t++) {
                    SessionIndex.Index mine = t % 2 == 0 ? one : two;
                    int me = t;
                    futures.add(pool.submit((Callable<Object>) () -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        for (int i = 0; i < 25; i++) mine.add(new SessionIndex.Tracked("r" + r + "-" + me + "-" + i, "ada-" + r, null, null, null));
                        return null;
                    }));
                }
                for (Future<Object> future : futures) future.get(30, TimeUnit.SECONDS);
                assertEquals(200, one.byPerson("ada-" + r).size(), "round " + r);
                assertEquals(200, two.byPerson("ada-" + r).size(), "round " + r);
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
