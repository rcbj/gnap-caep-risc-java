// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.ssf.SessionIndex;
import com.iyasec.gnap.ssf.SignalsReceiver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The permanent concurrency suite for the Shared Signals receiver and its
 * session index: request threads tracking and untracking sessions while the
 * poll thread delivers events.
 */
class ConcurrencySsfTest {
    static ConcurrencyStub stub;
    static ExecutorService pool;

    @BeforeAll
    static void up() throws Exception {
        stub = new ConcurrencyStub();
        pool = Executors.newCachedThreadPool();
    }

    @AfterAll
    static void down() {
        if (pool != null) pool.shutdownNow();
        if (stub != null) stub.close();
    }

    private static SignalsReceiver receiver(Set<String> ended) {
        SignalsReceiver created = new SignalsReceiver(stub.base, (ids, event) -> ended.addAll(ids), Map.of(), null, 60_000L);
        created.setOnError(line -> { });
        return created;
    }

    private static void together(List<Callable<Object>> tasks) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(tasks.size());
        List<Future<Object>> futures = new ArrayList<>();
        for (Callable<Object> task : tasks) {
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return task.call();
            }));
        }
        for (Future<Object> future : futures) future.get(30, TimeUnit.SECONDS);
    }

    /**
     * Finding: start() was not atomic, so concurrent callers each discovered
     * the transmitter, created a stream and started a poll loop. Now one
     * caller starts it and the others find it running.
     */
    @Test
    void concurrencyStartIsAtomic() throws Exception {
        for (int round = 0; round < 10; round++) {
            stub.resetCounts();
            SignalsReceiver receiver = receiver(ConcurrentHashMap.newKeySet());
            List<Callable<Object>> tasks = new ArrayList<>();
            for (int t = 0; t < 8; t++) tasks.add(() -> {
                receiver.start();
                return null;
            });
            try {
                together(tasks);
                assertEquals(1, stub.count("GET /.well-known/ssf-configuration"), "round " + round + ": discovery must run once");
                assertEquals(1, stub.count("POST /ssf/stream"), "round " + round + ": one stream must be created");
            } finally {
                receiver.stop();
            }
        }
    }

    /**
     * Finding: Add Subject and Remove Subject checked the record, called the
     * transmitter and updated the record without one lock. A person's last
     * session signing out while a new one signs in could leave the transmitter
     * without the subject although a session of theirs is tracked. The
     * transmitter here applies a removal late, as a slow one would.
     */
    @Test
    void concurrencyTrackAndUntrackKeepTheSubject() throws Exception {
        stub.removeSubjectDelayMs = 40;
        SignalsReceiver receiver = receiver(ConcurrentHashMap.newKeySet());
        try {
            receiver.start();
            for (int round = 0; round < 25; round++) {
                String person = "urn:uuid:keep-" + round;
                receiver.track(new SessionIndex.Tracked("old-" + round, person, null, null, null));
                assertTrue(stub.holdsSubject(person));
                CountDownLatch removing = new CountDownLatch(1);
                int me = round;
                Future<?> out = pool.submit(() -> {
                    removing.countDown();
                    receiver.untrack("old-" + me);
                });
                Future<?> in = pool.submit(() -> {
                    try {
                        removing.await();
                        Thread.sleep(10);
                    } catch (InterruptedException err) {
                        Thread.currentThread().interrupt();
                    }
                    receiver.track(new SessionIndex.Tracked("new-" + me, person, null, null, null));
                });
                out.get(10, TimeUnit.SECONDS);
                in.get(10, TimeUnit.SECONDS);
                assertTrue(stub.holdsSubject(person), "round " + round + ": a tracked person's subject was removed from the stream");
                receiver.untrack("new-" + round);
                assertFalse(stub.holdsSubject(person), "round " + round + ": nobody is tracked, so the subject must be removed");
            }
        } finally {
            stub.removeSubjectDelayMs = 0;
            receiver.stop();
        }
    }

    /**
     * Many threads track and untrack sessions of the same few people at once.
     * At the end, the transmitter holds exactly the people still tracked.
     */
    @Test
    void concurrencyManyTrackersAgreeWithTheTransmitter() throws Exception {
        SignalsReceiver receiver = receiver(ConcurrentHashMap.newKeySet());
        try {
            receiver.start();
            List<Callable<Object>> tasks = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                int me = t;
                tasks.add(() -> {
                    for (int i = 0; i < 40; i++) {
                        String person = "urn:uuid:many-" + (i % 3);
                        String id = "t" + me + "-" + i;
                        receiver.track(new SessionIndex.Tracked(id, person, null, null, null));
                        if (!(me == 0 && i >= 37)) receiver.untrack(id);
                    }
                    return null;
                });
            }
            together(tasks);
            // Thread 0 keeps its sessions 37, 38 and 39: one each of the three people.
            for (int p = 0; p < 3; p++) assertTrue(stub.holdsSubject("urn:uuid:many-" + p), "person " + p + " is tracked");
            for (int i = 37; i < 40; i++) receiver.untrack("t0-" + i);
            for (int p = 0; p < 3; p++) assertFalse(stub.holdsSubject("urn:uuid:many-" + p), "person " + p + " is no longer tracked");
        } finally {
            receiver.stop();
        }
    }

    /** A session-revoked event for A, while A and B are signed in, ends A's sessions only. */
    @Test
    void concurrencySessionRevokedEndsOnlyThatPerson() throws Exception {
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = receiver(ended);
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        receiver.on("*", event -> seen.add(event.type));
        try {
            receiver.start();
            List<Callable<Object>> tasks = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                int me = t;
                tasks.add(() -> {
                    String person = me % 2 == 0 ? "urn:uuid:person-a" : "urn:uuid:person-b";
                    receiver.track(new SessionIndex.Tracked("session-" + me, person, null, null, null));
                    return null;
                });
            }
            together(tasks);
            stub.queueSessionRevoked("jti-a", "urn:uuid:person-a");
            receiver.pollOnce();
            assertEquals(Set.of("session-0", "session-2", "session-4", "session-6"), ended);
            assertTrue(seen.contains("https://schemas.openid.net/secevent/caep/event-type/session-revoked"));
            assertTrue(stub.holdsSubject("urn:uuid:person-b"));
        } finally {
            receiver.stop();
        }
    }

    /** Polls from many threads racing stop(): nothing throws, and no poll runs after stop returns. */
    @Test
    void concurrencyPollVersusStop() throws Exception {
        for (int round = 0; round < 5; round++) {
            SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> { }, Map.of(), null, 20L);
            receiver.setOnError(line -> { });
            receiver.start();
            AtomicInteger unexpected = new AtomicInteger();
            List<Callable<Object>> tasks = new ArrayList<>();
            for (int t = 0; t < 8; t++) tasks.add(() -> {
                for (int i = 0; i < 5; i++) {
                    try {
                        receiver.pollOnce();
                    } catch (GnapError err) {
                        // A poll may fail while the stream is stopping; it must not be anything else.
                    } catch (RuntimeException err) {
                        unexpected.incrementAndGet();
                    }
                }
                return null;
            });
            tasks.add(() -> {
                Thread.sleep(5);
                receiver.stop();
                return null;
            });
            together(tasks);
            assertEquals(0, unexpected.get());
            int after = stub.count("POST /ssf/poll/s" + streamNumber(receiver));
            Thread.sleep(150);
            assertEquals(after, stub.count("POST /ssf/poll/s" + streamNumber(receiver)), "round " + round + ": the poll loop ran after stop");
        }
    }

    private static String streamNumber(SignalsReceiver receiver) {
        return String.valueOf(receiver.stream().get("stream_id")).substring(1);
    }

    /** The session index under concurrent add, remove, find and iterate: no exception, no lost session. */
    @Test
    void concurrencySessionIndexStore() throws Exception {
        SessionIndex.Memory index = new SessionIndex.Memory();
        AtomicInteger lost = new AtomicInteger();
        long end = System.currentTimeMillis() + 1500;
        List<Callable<Object>> tasks = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            int me = t;
            tasks.add(() -> {
                int i = 0;
                while (System.currentTimeMillis() < end) {
                    String id = "s" + me + "-" + (i++);
                    index.add(new SessionIndex.Tracked(id, "p" + me, "p" + me + "@example.com", "idp-" + me, null));
                    if (index.get(id) == null || !index.byPerson("p" + me).contains(id)) lost.incrementAndGet();
                    index.remove(id);
                }
                return null;
            });
        }
        tasks.add(() -> {
            while (System.currentTimeMillis() < end) {
                index.byPerson("p0");
                index.byEmail("p1@example.com");
                index.byIdpSession("idp-2");
                index.snapshot();
            }
            return null;
        });
        together(tasks);
        assertEquals(0, lost.get());
        assertTrue(index.snapshot().isEmpty());
    }
}
