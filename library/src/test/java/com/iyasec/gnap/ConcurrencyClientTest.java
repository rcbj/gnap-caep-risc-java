// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The permanent concurrency suite for {@link GnapClient}: one client shared by
 * many request threads, as a web application shares it. Threads start together
 * on a barrier, and each race is repeated over many rounds.
 */
class ConcurrencyClientTest {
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

    /** Runs the tasks released together, and returns their results (an exception counts as null). */
    static <T> List<T> together(List<Callable<T>> tasks, AtomicInteger thrown) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(tasks.size());
        List<Future<T>> futures = new ArrayList<>();
        for (Callable<T> task : tasks) {
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                try {
                    return task.call();
                } catch (Exception err) {
                    if (!(err instanceof GnapError)) thrown.incrementAndGet();
                    return null;
                }
            }));
        }
        List<T> out = new ArrayList<>();
        for (Future<T> future : futures) out.add(future.get(30, TimeUnit.SECONDS));
        return out;
    }

    /**
     * Finding: two finishRedirect calls with one interact_ref could both pass
     * the "already used" check and both continue the grant. The claim is now
     * atomic and made before the HTTP continue: exactly one caller succeeds and
     * the authorization server sees exactly one continuation request.
     */
    @Test
    void concurrencyOneFinishIsContinuedExactlyOnce() throws Exception {
        GnapClient gnap = stub.client(null);
        int rounds = 150;
        int threads = 12;
        AtomicInteger thrown = new AtomicInteger();
        for (int round = 0; round < rounds; round++) {
            GnapClient.GrantResult started = gnap.requestGrant();
            int n = ConcurrencyStub.grantOf(started.redirectUrl);
            String ref = "ref-person" + round + "-" + n;
            Map<String, String> query = Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref);
            List<Callable<GnapClient.Finished>> tasks = new ArrayList<>();
            for (int t = 0; t < threads; t++) tasks.add(() -> gnap.finishRedirect(query, List.of(started.pending.id)));
            List<GnapClient.Finished> results = together(tasks, thrown);
            long succeeded = results.stream().filter(item -> item != null).count();
            assertEquals(1, succeeded, "round " + round + ": one finish must be continued exactly once");
            assertEquals(1, stub.continues.get(n).get(), "round " + round + ": the authorization server saw more than one continuation");
        }
        assertEquals(0, thrown.get(), "no thread may fail with anything but a GnapError");
    }

    /**
     * Many users sign in at once through one shared client. Each ends with
     * their own subject and their own token; nothing is lost or crossed.
     */
    @Test
    void concurrencyManyUsersSignInAtOnce() throws Exception {
        GnapClient gnap = stub.client(null);
        int users = 16;
        for (int round = 0; round < 10; round++) {
            List<Callable<String>> tasks = new ArrayList<>();
            for (int u = 0; u < users; u++) {
                String person = "user" + u + "r" + round;
                tasks.add(() -> {
                    GnapClient.GrantResult started = gnap.requestGrant();
                    int n = ConcurrencyStub.grantOf(started.redirectUrl);
                    String ref = "ref-" + person + "-" + n;
                    GnapClient.Finished done = gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id));
                    assertEquals(person, done.grant.subject.sub);
                    assertEquals("access-" + person + "-" + n, done.grant.accessToken);
                    return done.grant.subject.sub;
                });
            }
            AtomicInteger thrown = new AtomicInteger();
            List<String> subjects = together(tasks, thrown);
            assertEquals(0, thrown.get());
            assertTrue(subjects.stream().allMatch(item -> item != null), "every user must finish signing in");
            assertEquals(users, new HashSet<>(subjects).size(), "no two users may end with the same subject");
        }
    }

    /**
     * Finding: discover() ran removeIf on the subject-format lists while
     * requestGrant copied them, and the discovery document was a racy lazy
     * cache. Concurrent first requests now discover once (a single flight) and
     * every request names only formats the server supports.
     */
    @Test
    void concurrencyDiscoveryIsASingleFlight() throws Exception {
        for (int round = 0; round < 20; round++) {
            GnapClient gnap = stub.client(null);
            stub.resetCounts();
            List<Callable<GnapClient.GrantResult>> tasks = new ArrayList<>();
            for (int t = 0; t < 12; t++) tasks.add(gnap::requestGrant);
            AtomicInteger thrown = new AtomicInteger();
            List<GnapClient.GrantResult> results = together(tasks, thrown);
            assertEquals(0, thrown.get(), "round " + round + ": no exception");
            assertTrue(results.stream().allMatch(item -> item != null && item.pending != null));
            assertEquals(1, stub.count("OPTIONS /gnap"), "round " + round + ": discovery must run once");
        }
    }

    /**
     * Finding: the issuer's keys were a racy lazy cache. Concurrent first
     * id_token checks now fetch the JWKS once.
     */
    @Test
    void concurrencyIssuerKeysAreFetchedOnce() throws Exception {
        stub.idTokens = true;
        stub.jwksDelayMs = 50;
        try {
            for (int round = 0; round < 5; round++) {
                GnapClient gnap = stub.client(null);
                List<GnapClient.GrantResult> started = new ArrayList<>();
                for (int t = 0; t < 10; t++) started.add(gnap.requestGrant());
                stub.resetCounts();
                List<Callable<GnapClient.Finished>> tasks = new ArrayList<>();
                for (int t = 0; t < started.size(); t++) {
                    GnapClient.GrantResult one = started.get(t);
                    int n = ConcurrencyStub.grantOf(one.redirectUrl);
                    String ref = "ref-keys" + t + "-" + n;
                    tasks.add(() -> gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(one.pending.id)));
                }
                AtomicInteger thrown = new AtomicInteger();
                List<GnapClient.Finished> results = together(tasks, thrown);
                assertEquals(0, thrown.get());
                assertTrue(results.stream().allMatch(item -> item != null && item.grant.subject.assertionVerified));
                assertEquals(1, stub.count("GET /jwks"), "round " + round + ": the JWKS must be fetched once");
            }
        } finally {
            stub.idTokens = false;
            stub.jwksDelayMs = 0;
        }
    }

    /**
     * Finding: the revoked continuations were an ArrayDeque written by revoke
     * and read by decideGrant on other threads. Every URI recorded from many
     * threads at once is now remembered, while readers ask concurrently.
     */
    @Test
    void concurrencyRevokedGrantsAreAllRemembered() throws Exception {
        for (int round = 0; round < 10; round++) {
            GnapClient gnap = stub.client(null);
            int writers = 8;
            int each = 500;
            List<Callable<Integer>> tasks = new ArrayList<>();
            for (int w = 0; w < writers; w++) {
                int me = w;
                tasks.add(() -> {
                    for (int i = 0; i < each; i++) gnap.rememberRevoked("https://as.example/continue/" + me + "-" + i);
                    return 0;
                });
            }
            for (int r = 0; r < 4; r++) {
                tasks.add(() -> {
                    for (int i = 0; i < each; i++) gnap.isRevoked("https://as.example/continue/0-" + i);
                    return 0;
                });
            }
            AtomicInteger thrown = new AtomicInteger();
            List<Integer> done = together(tasks, thrown);
            assertEquals(0, thrown.get());
            assertTrue(done.stream().allMatch(item -> item != null), "round " + round + ": no reader or writer may throw");
            for (int w = 0; w < writers; w++) {
                for (int i = 0; i < each; i++) {
                    assertTrue(gnap.isRevoked("https://as.example/continue/" + w + "-" + i), "round " + round + ": a revoked grant was lost");
                }
            }
        }
    }

    /**
     * A client grant (no interaction, no subject) for a Shared Signals
     * receiver, asked for from many threads at once.
     */
    @Test
    void concurrencyClientGrants() throws Exception {
        GnapClient gnap = stub.client(null);
        List<Callable<GnapClient.Grant>> tasks = new ArrayList<>();
        for (int t = 0; t < 8; t++) tasks.add(() -> gnap.requestClientGrant(null));
        AtomicInteger thrown = new AtomicInteger();
        List<GnapClient.Grant> grants = together(tasks, thrown);
        assertEquals(0, thrown.get());
        for (GnapClient.Grant grant : grants) {
            assertNotNull(grant);
            assertEquals("client-token", grant.accessToken);
            assertNull(grant.subject);
        }
    }

    /** Sign-ins started, finished and abandoned at once leave the pending set consistent. */
    @Test
    void concurrencyPendingGrantsUnderLoad() throws Exception {
        GnapClient gnap = stub.client(null);
        Set<String> finished = ConcurrentHashMap.newKeySet();
        List<Callable<Integer>> tasks = new ArrayList<>();
        for (int t = 0; t < 12; t++) {
            int me = t;
            tasks.add(() -> {
                for (int i = 0; i < 20; i++) {
                    GnapClient.GrantResult started = gnap.requestGrant();
                    if (i % 3 == 0) continue;
                    int n = ConcurrencyStub.grantOf(started.redirectUrl);
                    String ref = "ref-p" + me + "x" + i + "-" + n;
                    GnapClient.Finished done = gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id));
                    assertTrue(finished.add(done.grant.accessToken));
                }
                return 0;
            });
        }
        AtomicInteger thrown = new AtomicInteger();
        List<Integer> done = together(tasks, thrown);
        assertEquals(0, thrown.get());
        assertTrue(done.stream().allMatch(item -> item != null));
        assertEquals(12 * 13, finished.size());
    }
}
