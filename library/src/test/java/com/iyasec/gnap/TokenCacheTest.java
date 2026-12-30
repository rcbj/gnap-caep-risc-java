// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.ssf.Events;
import com.iyasec.gnap.ssf.SessionIndex;
import com.iyasec.gnap.ssf.SessionStore;
import com.iyasec.gnap.ssf.SignalsReceiver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The token cache (docs/token-cache.md): envelopes, slots, key providers,
 * lifetimes in the configuration, the sealed grants in progress, single-flight
 * rotation, redaction, and revocation through a shared session store.
 */
class TokenCacheTest {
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

    /**
     * A receiver polls once as it starts, so a SET another test left queued
     * (unacknowledged when its receiver stopped) would reach this one.
     */
    @BeforeEach
    void emptyTheQueue() {
        synchronized (stub.queue) {
            stub.queue.clear();
        }
    }

    /** Drops every SET another test left queued, so a poll delivers only this test's. */
    private static void queueOnly(String jti, String type, Map<String, Object> subId) throws Exception {
        synchronized (stub.queue) {
            stub.queue.clear();
        }
        stub.queueEvent(jti, type, subId);
    }

    private static byte[] key(int fill) {
        byte[] out = new byte[32];
        Arrays.fill(out, (byte) fill);
        return out;
    }

    @Test
    void anEnvelopesMarkerIsReadableWithoutTheKeyAndCannotBeChanged() {
        CacheKeyProvider keys = CacheKeyProvider.random();
        byte[] plain = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
        String sealed = CacheSeal.seal(keys, "ns", "slot-a", plain, "m-1");
        assertEquals("m-1", CacheSeal.marker(sealed));
        assertArrayEquals(plain, CacheSeal.open(keys, "ns", "slot-a", sealed));
        assertEquals(CacheSeal.Status.INVALID, CacheSeal.read(keys, "ns", "slot-a", sealed.replace("\"m-1\"", "\"m-2\"")).status(), "changed");
        String stripped = sealed.replace(",\"marker\":\"m-1\"", "");
        assertNull(CacheSeal.marker(stripped));
        assertEquals(CacheSeal.Status.INVALID, CacheSeal.read(keys, "ns", "slot-a", stripped).status(), "taken off");
        assertNull(CacheSeal.marker(CacheSeal.seal(keys, "ns", "slot-a", plain)), "none by default");
    }

    @Test
    void anEnvelopeOpensOnlyInItsOwnSlotUnderItsOwnKey() {
        CacheKeyProvider keys = CacheKeyProvider.random();
        byte[] plain = "{\"secret\":\"continuation-token-1\"}".getBytes(StandardCharsets.UTF_8);
        String first = CacheSeal.seal(keys, "ns", "slot-a", plain);
        String second = CacheSeal.seal(keys, "ns", "slot-a", plain);
        assertNotEquals(first, second, "a fresh nonce per write");
        assertFalse(first.contains("continuation-token-1"));
        Map<String, Object> envelope = Json.map(Json.parse(first));
        assertEquals(Set.of("v", "kid", "nonce", "ct"), envelope.keySet());
        assertEquals(12, Json.b64urlDecode((String) envelope.get("nonce")).length);
        assertArrayEquals(plain, CacheSeal.open(keys, "ns", "slot-a", first));
        assertNull(CacheSeal.open(keys, "ns", "slot-b", first), "another slot");
        assertNull(CacheSeal.open(keys, "other", "slot-a", first), "another namespace");
        assertNull(CacheSeal.open(CacheKeyProvider.random(), "ns", "slot-a", first), "another key");
        assertNull(CacheSeal.open(keys, "ns", "slot-a", "{\"secret\":\"legacy\"}"), "a plaintext entry");
        String ct = (String) envelope.get("ct");
        String flipped = first.replace(ct, (ct.charAt(0) == 'A' ? "B" : "A") + ct.substring(1));
        assertNull(CacheSeal.open(keys, "ns", "slot-a", flipped), "a changed byte");
        assertNull(CacheSeal.open(null, "ns", "slot-a", first), "no provider");
    }

    @Test
    void slotsAreKeyedHashesThatSeparateNamespaces() {
        CacheKeyProvider keys = CacheKeyProvider.random();
        String a = CacheSeal.slot(keys, "gnap-pending", "id-1");
        assertEquals(a, CacheSeal.slot(keys, "gnap-pending", "id-1"));
        assertNotEquals(a, CacheSeal.slot(keys, "gnap-used", "id-1"));
        assertNotEquals(a, CacheSeal.slot(CacheKeyProvider.random(), "gnap-pending", "id-1"));
        assertFalse(a.contains("id-1"));
        String plain = CacheSeal.slot(null, "gnap-pending", "id-1");
        assertEquals(43, plain.length());
        assertNotEquals(a, plain);
    }

    @Test
    void aStaticProviderRotatesAndRefusesBadKeys() {
        CacheKeyProvider before = CacheKeyProvider.of(Map.of("k1", key(1)), "k1", key(9));
        CacheKeyProvider after = CacheKeyProvider.of(Map.of("k1", key(1), "k2", key(2)), "k2", key(9));
        String slot = CacheSeal.slot(before, "ns", "id");
        assertEquals(slot, CacheSeal.slot(after, "ns", "id"), "the index key did not change");
        String old = CacheSeal.seal(before, "ns", slot, new byte[] {1, 2, 3});
        assertArrayEquals(new byte[] {1, 2, 3}, CacheSeal.open(after, "ns", slot, old));
        assertTrue(CacheSeal.seal(after, "ns", slot, new byte[] {4}).contains("\"kid\":\"k2\""));
        assertThrows(GnapError.class, () -> CacheKeyProvider.of(Map.of("k1", new byte[31]), "k1", key(9)));
        assertThrows(GnapError.class, () -> CacheKeyProvider.of(Map.of("k1", key(1)), "k3", key(9)));
        assertThrows(GnapError.class, () -> CacheKeyProvider.of(Map.of("k1", key(1)), "k1", new byte[16]));
        assertFalse(after.toString().contains("[1, 1"));
        assertTrue(after.current().toString().contains("<redacted>"));
    }

    @Test
    void theTokenCacheLifetimesAreConfigured() {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("grantEndpoint", stub.base + "/gnap");
        raw.put("application", "concurrency-demo");
        raw.put("finishUri", "http://127.0.0.1:9/callback");
        raw.put("allowInsecure", true);
        raw.put("access", List.of("orders.read"));
        raw.put("keyProof", "httpsig");
        raw.put("privateKey", stub.clientPem.privateKeyPem);
        raw.put("certificate", stub.clientPem.certificatePem);
        raw.put("signals", false);
        Config.Resolved defaults = Config.resolve(raw, Path.of("."));
        assertEquals(86_400, defaults.tokenCache.idleSec);
        assertEquals(2_592_000, defaults.tokenCache.absoluteSec);
        raw.put("tokenCache", Map.of("idleTimeoutSec", 0, "absoluteLifetimeSec", 3600));
        Config.Resolved set = Config.resolve(raw, Path.of("."));
        assertEquals(0, set.tokenCache.idleSec);
        assertEquals(3600, set.tokenCache.absoluteSec);
        raw.put("tokenCache", Map.of("idleTimeoutSec", -1));
        assertThrows(GnapError.class, () -> Config.resolve(raw, Path.of(".")));
        raw.put("tokenCache", Map.of("idle", 5));
        assertThrows(GnapError.class, () -> Config.resolve(raw, Path.of(".")));
        raw.put("tokenCache", "1d");
        assertThrows(GnapError.class, () -> Config.resolve(raw, Path.of(".")));
    }

    @Test
    void lifetimesAreCheckedAtTheirBounds() {
        CacheLifetimes both = new CacheLifetimes(60, 3600);
        long t = 1_000;
        assertFalse(both.expired(t, t, t + 59_999));
        assertTrue(both.expired(t, t, t + 60_000));
        assertFalse(both.expired(t, t + 3_000_000, t + 3_000_001));
        assertTrue(both.expired(t, t + 3_599_000, t + 3_600_000));
        CacheLifetimes off = new CacheLifetimes(0, 0);
        assertFalse(off.expired(t, t, Long.MAX_VALUE / 2));
        // A time that is not known (0 or less) is not measured: such an entry
        // stays where a revocation can reach it.
        assertFalse(both.expired(0, 0, Long.MAX_VALUE / 2), "unknown times");
        assertFalse(both.expired(-5, -5, Long.MAX_VALUE / 2));
        assertTrue(both.expired(0, t, t + 60_000), "a known last use is still measured");
        assertFalse(both.due(0, 59_999));
        assertTrue(both.due(0, 60_000));
        assertFalse(off.due(0, 120_000), "no write-back without an idle timeout");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> pendingOf(GnapClient gnap) throws Exception {
        Field field = GnapClient.class.getDeclaredField("pending");
        field.setAccessible(true);
        return (Map<String, Object>) field.get(gnap);
    }

    private static String envelopeOf(Object held) throws Exception {
        var accessor = held.getClass().getRecordComponents()[0].getAccessor();
        accessor.setAccessible(true);
        return (String) accessor.invoke(held);
    }

    @Test
    void aGrantInProgressIsSealedAndKeyedByAHash() throws Exception {
        GnapClient gnap = stub.client(null);
        GnapClient.GrantResult started = gnap.requestGrant();
        Map<String, Object> pending = pendingOf(gnap);
        synchronized (pending) {
            assertFalse(pending.containsKey(started.pending.id));
            for (Map.Entry<String, Object> entry : pending.entrySet()) {
                String envelope = envelopeOf(entry.getValue());
                assertFalse(envelope.contains(started.pending.continuation.accessToken));
                int g = ConcurrencyStub.grantOf(started.redirectUrl);
                assertFalse(envelope.contains(stub.clientNonce(g)));
                assertFalse(envelope.contains("server-nonce-" + g));
                assertTrue(envelope.startsWith("{\"v\":1,"));
            }
        }
        started.pending.context = "the application's context";
        int n = ConcurrencyStub.grantOf(started.redirectUrl);
        String ref = "ref-ada-" + n;
        GnapClient.Finished done = gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id));
        assertEquals("ada", done.grant.subject.sub);
        GnapError again = assertThrows(GnapError.class,
                () -> gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id)));
        assertTrue(again.getMessage().contains("already used"), again.getMessage());
    }

    @Test
    void aSharedSignalsEventForgetsTheGrantsInProgressOfItsSubjectOnly() throws Exception {
        GnapClient gnap = stub.client(null);
        GnapClient.GrantResult ada = gnap.requestGrant(null, null, "ada", true);
        GnapClient.GrantResult bob = gnap.requestGrant(null, null, "bob", true);
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> ended.addAll(ids), Map.of(), null, 60_000L);
        receiver.setOnError(line -> { });
        gnap.attach(receiver);
        try {
            receiver.start();
            queueOnly("jti-forget", Events.ACCOUNT_DISABLED, Map.of("format", "iss_sub", "iss", stub.base, "sub", "ada"));
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        int adaN = ConcurrencyStub.grantOf(ada.redirectUrl);
        String adaRef = "ref-ada-" + adaN;
        assertThrows(GnapError.class,
                () -> gnap.finishRedirect(Map.of("hash", stub.finishHash(adaN, adaRef), "interact_ref", adaRef), List.of(ada.pending.id)));
        int bobN = ConcurrencyStub.grantOf(bob.redirectUrl);
        String bobRef = "ref-bob-" + bobN;
        assertEquals("bob", gnap.finishRedirect(Map.of("hash", stub.finishHash(bobN, bobRef), "interact_ref", bobRef), List.of(bob.pending.id)).grant.subject.sub);
        assertEquals(0, gnap.forgetPendingOf("nobody"));
    }

    @Test
    void concurrentRotationsOfOneGrantAreOneRequest() throws Exception {
        stub.manageTokens = true;
        stub.rotateDelayMs = 150;
        try {
            GnapClient gnap = stub.client(null);
            for (int round = 0; round < 5; round++) {
                GnapClient.GrantResult started = gnap.requestGrant();
                int n = ConcurrencyStub.grantOf(started.redirectUrl);
                String ref = "ref-rot-" + n;
                GnapClient.Grant grant = gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id)).grant;
                assertNotNull(grant.manage);
                CyclicBarrier barrier = new CyclicBarrier(8);
                List<Future<GnapClient.Grant>> futures = new ArrayList<>();
                for (int t = 0; t < 8; t++) {
                    futures.add(pool.submit(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        return gnap.ensureFresh(grant, grant.expiresAt);
                    }));
                }
                Set<String> tokens = ConcurrentHashMap.newKeySet();
                for (Future<GnapClient.Grant> future : futures) tokens.add(future.get(30, TimeUnit.SECONDS).accessToken);
                assertEquals(1, stub.rotations.get(n).get(), "round " + round + ": one rotation request");
                assertEquals(Set.of("rotated-" + n + "-1"), tokens);
            }
        } finally {
            stub.manageTokens = false;
            stub.rotateDelayMs = 0;
        }
    }

    @Test
    void nothingPrintsATokenANonceOrAKey() throws Exception {
        GnapClient gnap = stub.client(null);
        GnapClient.GrantResult started = gnap.requestGrant();
        String printed = started.toString() + started.pending + started.pending.continuation;
        assertFalse(printed.contains(started.pending.continuation.accessToken), printed);
        int sent = ConcurrencyStub.grantOf(started.redirectUrl);
        String nonce = stub.clientNonce(sent);
        assertNotNull(nonce);
        assertNotEquals(nonce, started.pending.id, "the pending id is an independent random value");
        assertEquals(32, Json.b64urlDecode(started.pending.id).length);
        assertNull(started.pending.clientNonce, "no nonce on the Pending handed out");
        assertNull(started.pending.serverNonce);
        assertFalse(printed.contains(nonce), printed);
        assertFalse(printed.contains("server-nonce-" + sent), printed);
        for (java.lang.reflect.Field field : GnapClient.Pending.class.getFields()) {
            assertFalse(String.valueOf(field.get(started.pending)).contains(nonce), field.getName());
        }
        for (java.lang.reflect.Field field : GnapClient.GrantResult.class.getFields()) {
            assertFalse(String.valueOf(field.get(started)).contains(nonce), field.getName());
        }
        int n = ConcurrencyStub.grantOf(started.redirectUrl);
        String ref = "ref-eve-" + n;
        GnapClient.Finished done = gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(started.pending.id));
        String grant = done.toString() + done.grant;
        assertFalse(grant.contains(done.grant.accessToken), grant);
        assertFalse(grant.contains(done.grant.continuation.accessToken), grant);
        assertTrue(grant.contains("<redacted>"));
        GnapError.Continuation carried = new GnapError.Continuation("https://as.example/c", "carried-token", 1.0);
        assertFalse(carried.toString().contains("carried-token"));
        String clientKey = gnap.key().toString();
        assertFalse(clientKey.contains("PRIVATE"), clientKey);
        assertFalse(clientKey.contains(gnap.key().privatePem().split("\n")[1]), clientKey);
        SignalsReceiver.Unauthorized refused = new SignalsReceiver.Unauthorized(401, "POST", "https://t.example/poll", "GNAP the-token");
        assertFalse(refused.toString().contains("the-token"), refused.toString());
        SessionIndex.Tracked tracked = new SessionIndex.Tracked("cookie-value-1", "ada", "ada@example.com", "idp-sid-1", null);
        assertFalse(tracked.toString().contains("cookie-value-1"));
        assertFalse(tracked.toString().contains("idp-sid-1"));
        assertFalse(CacheKeyProvider.random().toString().matches(".*[A-Za-z0-9_-]{43}.*"));
    }

    // --- Revocation through a shared store: two receivers, as two processes would be.

    private static SignalsReceiver sharing(SessionStore store, CacheKeyProvider keys, Set<String> ended) {
        SignalsReceiver created = new SignalsReceiver(stub.base, (ids, event) -> ended.addAll(ids), Map.of(), null, 60_000L);
        created.setOnError(line -> { });
        created.setAddSubjects(false);
        created.useSessionIndex(new SessionIndex.Index(store, keys));
        return created;
    }

    private static Map<String, Object> issSub(String sub) {
        return Map.of("format", "iss_sub", "iss", stub.base, "sub", sub);
    }

    @Test
    void eachEndingEventRemovesExactlyItsSessionsThroughTheSharedStore() throws Exception {
        assertEquals(List.of(Events.SESSION_REVOKED, Events.ACCOUNT_DISABLED, Events.ACCOUNT_PURGED,
                Events.CREDENTIAL_COMPROMISE, Events.SESSIONS_REVOKED), Events.DEFAULT_ENDING, "the default is unchanged");
        assertFalse(Events.DEFAULT_EVENTS_REQUESTED.contains(Events.IDENTIFIER_CHANGED), "the requested events are unchanged");
        SignalsReceiver plain = new SignalsReceiver(stub.base, (ids, event) -> { }, Map.of(), null, 60_000L);
        assertFalse(plain.eventsRequested().contains(Events.IDENTIFIER_CHANGED));
        plain.endOn(Events.CACHE_REVOKING);
        assertTrue(plain.eventsRequested().contains(Events.IDENTIFIER_CHANGED), "endOn requests what it names");
        for (String type : Events.DEFAULT_ENDING) endsThroughTheSharedStore(type, null, true);
    }

    private static final List<String> OPT_IN = List.of(Events.CREDENTIAL_CHANGE, Events.TOKEN_CLAIMS_CHANGE, Events.IDENTIFIER_CHANGED);

    @Test
    void credentialClaimsAndIdentifierChangesEndNoSessionByDefault() throws Exception {
        for (String type : OPT_IN) endsThroughTheSharedStore(type, null, false);
    }

    @Test
    void endOnOptsInToEndingSessionsOnTheOtherEvents() throws Exception {
        for (String type : OPT_IN) endsThroughTheSharedStore(type, Events.CACHE_REVOKING, true);
    }

    private static int jti;

    private static void endsThroughTheSharedStore(String type, List<String> endOn, boolean ends) throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(3)), "k1", key(4));
        Set<String> endedA = ConcurrentHashMap.newKeySet();
        Set<String> endedB = ConcurrentHashMap.newKeySet();
        SignalsReceiver a = sharing(store, keys, endedA);
        SignalsReceiver b = sharing(store, keys, endedB);
        if (endOn != null) b.endOn(endOn);
        a.track(new SessionIndex.Tracked("A-ada-1", "ada", "ada@example.com", "sid-ada-1", null));
        a.track(new SessionIndex.Tracked("A-ada-2", "ada", "ada@example.com", "sid-ada-2", null));
        a.track(new SessionIndex.Tracked("A-bob-1", "bob", "bob@example.com", "sid-bob-1", null));
        b.track(new SessionIndex.Tracked("B-ada-3", "ada", "ada@example.com", "sid-ada-3", null));
        int before = store.size();
        try {
            synchronized (stub.queue) {
                stub.queue.clear();
            }
            b.start();
            queueOnly("jti-each-" + (jti++), type, issSub("ada"));
            b.pollOnce();
        } finally {
            b.stop();
        }
        assertTrue(endedA.isEmpty(), type);
        assertNotNull(a.sessionIndex().get("A-bob-1"), type + ": another person's session stays");
        assertEquals(List.of("A-bob-1"), a.sessionIndex().byPerson("bob"), type);
        if (ends) {
            assertEquals(Set.of("A-ada-1", "A-ada-2", "B-ada-3"), endedB, type);
            assertNull(a.sessionIndex().get("A-ada-1"), type + ": the other process no longer finds it");
            assertNull(a.sessionIndex().get("B-ada-3"), type);
            assertTrue(a.sessionIndex().byPerson("ada").isEmpty(), type);
        } else {
            assertTrue(endedB.isEmpty(), type + ": no session ends");
            assertEquals(before, store.size(), type + ": the index is left alone");
            assertEquals(List.of("A-ada-1", "A-ada-2", "B-ada-3"), a.sessionIndex().byPerson("ada"), type);
        }
    }

    @Test
    void anEmailEventForgetsTheGrantsInProgressWhoseUserNamedThatAddress() throws Exception {
        GnapClient gnap = stub.client(null);
        Map<String, Object> user = Map.of("sub_ids", List.of(Map.of("format", "email", "email", "Ada@Example.com")));
        GnapClient.GrantResult ada = gnap.requestGrant(null, user, null, true);
        GnapClient.GrantResult other = gnap.requestGrant(null, Map.of("sub_ids", List.of(Map.of("format", "email", "email", "bob@example.com"))), null, true);
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> { }, Map.of(), null, 60_000L);
        receiver.setOnError(line -> { });
        receiver.setAddSubjects(false);
        gnap.attach(receiver);
        try {
            receiver.start();
            queueOnly("jti-email", Events.ACCOUNT_PURGED, Map.of("format", "email", "email", "ada@EXAMPLE.com"));
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        int n = ConcurrencyStub.grantOf(ada.redirectUrl);
        String ref = "ref-ada-" + n;
        assertThrows(GnapError.class,
                () -> gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(ada.pending.id)));
        assertEquals(1, gnap.forgetPendingOfEmail("BOB@example.com"));
        assertEquals(0, gnap.forgetPendingOfEmail("bob@example.com"));
        assertNotNull(other.pending);
    }

    @Test
    void theContextOfAGrantInProgressSurvivesACollection() throws Exception {
        GnapClient gnap = stub.client(null);
        GnapClient.GrantResult started = gnap.requestGrant(null, null, "carol", true);
        started.pending.context = new StringBuilder("the application's context");
        String id = started.pending.id;
        int n = ConcurrencyStub.grantOf(started.redirectUrl);
        started = null;
        for (int i = 0; i < 3; i++) {
            System.gc();
            Thread.sleep(20);
        }
        String ref = "ref-dave-" + n;
        GnapError err = assertThrows(GnapError.class,
                () -> gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(id)));
        assertTrue(err.getMessage().contains("somebody other"), err.getMessage());
        assertEquals("the application's context", String.valueOf(err.context));
    }

    @Test
    void aPushFinishScansOutsideTheLockAndClaimsOnce() throws Exception {
        GnapClient gnap = stub.client(null);
        for (int round = 0; round < 10; round++) {
            List<GnapClient.GrantResult> started = new ArrayList<>();
            for (int i = 0; i < 20; i++) started.add(gnap.requestGrant());
            GnapClient.GrantResult target = started.get(round % 20);
            int n = ConcurrencyStub.grantOf(target.redirectUrl);
            String ref = "ref-push-" + n;
            Map<String, Object> body = Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref);
            CyclicBarrier barrier = new CyclicBarrier(8);
            List<Future<Object>> futures = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    try {
                        return gnap.finishPush(body);
                    } catch (GnapError err) {
                        return err.getMessage();
                    }
                }));
            }
            int finished = 0;
            for (Future<Object> future : futures) {
                Object result = future.get(30, TimeUnit.SECONDS);
                if (result instanceof GnapClient.Finished) finished++;
                else assertTrue(String.valueOf(result).contains("already used"), String.valueOf(result));
            }
            assertEquals(1, finished, "round " + round);
            assertEquals(1, stub.continues.get(n).get(), "round " + round);
        }
    }

    @Test
    void aCredentialChangeForgetsGrantsInProgressWithoutEndingSessions() throws Exception {
        GnapClient gnap = stub.client(null);
        GnapClient.GrantResult ada = gnap.requestGrant(null, null, "ada", true);
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> ended.addAll(ids), Map.of(), null, 60_000L);
        receiver.setOnError(line -> { });
        receiver.setAddSubjects(false);
        gnap.attach(receiver);
        receiver.track(new SessionIndex.Tracked("L-ada", "ada", null, null, null));
        try {
            receiver.start();
            queueOnly("jti-cred", Events.CREDENTIAL_CHANGE, issSub("ada"));
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        assertTrue(ended.isEmpty());
        assertNotNull(receiver.sessionIndex().get("L-ada"));
        int n = ConcurrencyStub.grantOf(ada.redirectUrl);
        String ref = "ref-ada-" + n;
        assertThrows(GnapError.class,
                () -> gnap.finishRedirect(Map.of("hash", stub.finishHash(n, ref), "interact_ref", ref), List.of(ada.pending.id)));
    }

    @Test
    void aSessionRevokedNamingAProviderSessionEndsThatSessionOnly() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(5)), "k1", key(6));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver a = sharing(store, keys, ConcurrentHashMap.newKeySet());
        SignalsReceiver b = sharing(store, keys, ended);
        a.track(new SessionIndex.Tracked("A-1", "ada", null, "sid-1", null));
        a.track(new SessionIndex.Tracked("A-2", "ada", null, "sid-2", null));
        try {
            b.start();
            Map<String, Object> complex = Map.of("format", "complex", "user", issSub("ada"), "session", Map.of("format", "opaque", "id", "sid-2"));
            queueOnly("jti-sid", Events.SESSION_REVOKED, complex);
            b.pollOnce();
        } finally {
            b.stop();
        }
        assertEquals(Set.of("A-2"), ended);
        assertNotNull(a.sessionIndex().get("A-1"));
        assertNull(a.sessionIndex().get("A-2"));
    }

    /** A store whose session deletes throw while {@code failDeletes} is set. */
    private static SessionStore failingDeletes(SessionStore.Memory inner, java.util.concurrent.atomic.AtomicInteger failDeletes) {
        return new SessionStore() {
            @Override public String get(String key) { return inner.get(key); }
            @Override public void put(String key, String value) { inner.put(key, value); }
            @Override public void remove(String key) { inner.remove(key); }
            @Override public List<String> keys(String prefix) { return inner.keys(prefix); }
            @Override public boolean compareAndSet(String key, String expected, String next) {
                if (key.startsWith("session/") && next == null && failDeletes.getAndDecrement() > 0) {
                    throw new IllegalStateException("the session store is down");
                }
                return inner.compareAndSet(key, expected, next);
            }
        };
    }

    private static boolean acknowledged(SignalsReceiver receiver, String jti) throws Exception {
        Field ack = SignalsReceiver.class.getDeclaredField("ack");
        ack.setAccessible(true);
        return ((List<?>) ack.get(receiver)).contains(jti);
    }

    private static boolean refused(SignalsReceiver receiver, String jti) throws Exception {
        Field errs = SignalsReceiver.class.getDeclaredField("errs");
        errs.setAccessible(true);
        return ((Map<?, ?>) errs.get(receiver)).containsKey(jti);
    }

    /**
     * A SET that ends two sessions, where removing the first fails here:
     * the application hears of both before either is removed, the second is
     * still removed, and the SET is left neither acknowledged nor refused,
     * so it comes again and the next delivery removes the first.
     */
    @Test
    void aRemovalThatFailsHereLeavesTheSetForRedeliveryAndLosesNoSession() throws Exception {
        java.util.concurrent.atomic.AtomicInteger failDeletes = new java.util.concurrent.atomic.AtomicInteger();
        SessionStore store = failingDeletes(new SessionStore.Memory(), failDeletes);
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(12)), "k1", key(13));
        List<List<String>> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> told.add(List.copyOf(ids)), Map.of(), null, 60_000L);
        receiver.setOnError(line -> { });
        receiver.setAddSubjects(false);
        receiver.useSessionIndex(new SessionIndex.Index(store, keys));
        receiver.track(new SessionIndex.Tracked("T-1", "ada", null, null, null));
        receiver.track(new SessionIndex.Tracked("T-2", "ada", null, null, null));
        try {
            receiver.start();
            failDeletes.set(1);
            queueOnly("jti-two", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertEquals(List.of(List.of("T-1", "T-2")), told, "both sessions are told before any removal");
            assertNotNull(receiver.sessionIndex().get("T-1"), "the one whose removal failed is still tracked");
            assertNull(receiver.sessionIndex().get("T-2"), "the next one was still removed");
            assertFalse(acknowledged(receiver, "jti-two"));
            assertFalse(refused(receiver, "jti-two"), "a failure here is not answered in setErrs");
            receiver.pollOnce();
            assertEquals(List.of(List.of("T-1", "T-2"), List.of("T-1")), told, "the redelivery ends the one left");
            assertNull(receiver.sessionIndex().get("T-1"));
            assertTrue(acknowledged(receiver, "jti-two"));
            assertEquals(0, receiver.retriesPending());
        } finally {
            receiver.stop();
        }
    }

    /**
     * Past the redelivery bound the SET is refused and its revocation kept
     * for retry. The retry ends the sessions created by the SET's time (plus
     * the skew), and spares one signed in after it.
     */
    @Test
    void aSetPastTheRedeliveryBoundIsRetriedForTheSessionsItCovers() throws Exception {
        java.util.concurrent.atomic.AtomicInteger failDeletes = new java.util.concurrent.atomic.AtomicInteger();
        SessionStore store = failingDeletes(new SessionStore.Memory(), failDeletes);
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(14)), "k1", key(15));
        SessionIndex.Index index = new SessionIndex.Index(store, keys);
        java.util.concurrent.atomic.AtomicLong ahead = new java.util.concurrent.atomic.AtomicLong();
        java.util.function.LongSupplier later = () -> System.currentTimeMillis() + ahead.get();
        java.lang.reflect.Method indexClock = SessionIndex.Index.class.getDeclaredMethod("clock", java.util.function.LongSupplier.class);
        indexClock.setAccessible(true);
        indexClock.invoke(index, later);
        List<List<String>> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> told.add(List.copyOf(ids)), Map.of(), null, 60_000L);
        java.lang.reflect.Method receiverClock = SignalsReceiver.class.getDeclaredMethod("clock", java.util.function.LongSupplier.class);
        receiverClock.setAccessible(true);
        receiverClock.invoke(receiver, later);
        receiver.setOnError(line -> { });
        receiver.setAddSubjects(false);
        receiver.useSessionIndex(index);
        receiver.track(new SessionIndex.Tracked("R-1", "ada", null, null, null));
        try {
            receiver.start();
            failDeletes.set(Integer.MAX_VALUE);
            queueOnly("jti-late", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertFalse(refused(receiver, "jti-late"));
            assertEquals(0, receiver.retriesPending());

            ahead.set(SignalsReceiver.MAX_REDELIVERY_AGE_MS + 60_000);
            receiver.pollOnce();
            assertTrue(refused(receiver, "jti-late"), "past the bound the SET is refused");
            assertEquals(1, receiver.retriesPending(), "and its revocation is kept");
            assertNotNull(index.get("R-1"));

            // A sign-in well after the SET: not covered by it.
            ahead.set(2 * 3_600_000L);
            receiver.track(new SessionIndex.Tracked("R-2", "ada", null, null, null));
            failDeletes.set(0);
            told.clear();
            receiver.pollOnce();
            assertEquals(0, receiver.retriesPending(), "the retry is applied");
            assertEquals(List.of(List.of("R-1")), told);
            assertNull(index.get("R-1"), "the session the SET covers is ended");
            assertNotNull(index.get("R-2"), "the later sign-in is spared");
        } finally {
            receiver.stop();
        }
    }

    /**
     * A SET issued longer ago than the redelivery bound is past it at its
     * first failure here: refused, and its revocation kept for retry.
     */
    @Test
    void aSetWithAnOldIatIsPastTheBoundAtItsFirstFailure() throws Exception {
        java.util.concurrent.atomic.AtomicInteger failDeletes = new java.util.concurrent.atomic.AtomicInteger(Integer.MAX_VALUE);
        SessionStore store = failingDeletes(new SessionStore.Memory(), failDeletes);
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(23)), "k1", key(24));
        SignalsReceiver receiver = sharing(store, keys, ConcurrentHashMap.newKeySet());
        receiver.track(new SessionIndex.Tracked("O-1", "ada", null, null, null));
        java.lang.reflect.Method clock = SignalsReceiver.class.getDeclaredMethod("clock", java.util.function.LongSupplier.class);
        clock.setAccessible(true);
        try {
            receiver.start();
            // The SET's iat is now on the transmitter; this receiver's clock
            // is past the bound from it.
            clock.invoke(receiver, (java.util.function.LongSupplier) () -> System.currentTimeMillis() + SignalsReceiver.MAX_REDELIVERY_AGE_MS + 60_000);
            queueOnly("jti-old", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertTrue(refused(receiver, "jti-old"), "refused at its first failure");
            assertEquals(1, receiver.retriesPending());
        } finally {
            receiver.stop();
        }
    }

    /**
     * A SET dropped from the first-failure map (here capped at one) is past
     * the redelivery bound when it comes again: refused, and its revocation
     * kept for retry, never given a fresh window.
     */
    @Test
    void aSetEvictedFromTheFirstFailureMapIsRefusedAtItsNextDelivery() throws Exception {
        java.util.concurrent.atomic.AtomicInteger failDeletes = new java.util.concurrent.atomic.AtomicInteger(Integer.MAX_VALUE);
        SessionStore store = failingDeletes(new SessionStore.Memory(), failDeletes);
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(19)), "k1", key(20));
        SignalsReceiver receiver = sharing(store, keys, ConcurrentHashMap.newKeySet());
        Field cap = SignalsReceiver.class.getDeclaredField("redeliveriesRemembered");
        cap.setAccessible(true);
        cap.setInt(receiver, 1);
        receiver.track(new SessionIndex.Tracked("V-a", "ada", null, null, null));
        receiver.track(new SessionIndex.Tracked("V-b", "bob", null, null, null));
        try {
            receiver.start();
            queueOnly("jti-A", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertFalse(refused(receiver, "jti-A"), "A is left for redelivery");
            stub.queueEvent("jti-B", Events.ACCOUNT_DISABLED, issSub("bob"));
            receiver.pollOnce();
            assertFalse(refused(receiver, "jti-A"), "A is still in its window");
            assertFalse(refused(receiver, "jti-B"), "B is left, and evicts A");
            assertEquals(0, receiver.retriesPending());
            receiver.pollOnce();
            assertTrue(refused(receiver, "jti-A"), "A, evicted, is refused at its next delivery");
            assertFalse(refused(receiver, "jti-B"));
            assertEquals(1, receiver.retriesPending(), "A's revocation is kept for retry");
        } finally {
            receiver.stop();
        }
    }

    /**
     * Within the redelivery bound, a session listed under the person that
     * this process cannot open is not deleted: the SET stays for
     * redelivery, while the sessions it can open are ended.
     */
    @Test
    void withinTheBoundASessionThisProcessCannotOpenStaysAndTheSetComesAgain() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        byte[] slots = key(27);
        CacheKeyProvider lacking = CacheKeyProvider.of(Map.of("k1", key(28)), "k1", slots);
        CacheKeyProvider newer = CacheKeyProvider.of(Map.of("k1", key(28), "k2", key(29)), "k2", slots);
        CacheKeyProvider both = CacheKeyProvider.of(Map.of("k1", key(28), "k2", key(29)), "k1", slots);
        SessionIndex.Index other = new SessionIndex.Index(store, newer);
        other.add(new SessionIndex.Tracked("U-1", "ada", null, null, null));
        // A process with both keys signs ada in too, and writes her list
        // under k1 again: readable here, while U-1 is not.
        new SessionIndex.Index(store, both).add(new SessionIndex.Tracked("U-2", "ada", null, null, null));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, lacking, ended);
        try {
            receiver.start();
            queueOnly("jti-unreadable", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertEquals(Set.of("U-2"), ended, "what it can open is ended");
            assertNotNull(other.get("U-1"), "what it cannot open is not deleted");
            assertFalse(acknowledged(receiver, "jti-unreadable"));
            assertFalse(refused(receiver, "jti-unreadable"), "the SET comes again");
        } finally {
            receiver.stop();
        }
    }

    /**
     * Past the bound, the retry removes the sessions this process could not
     * open at the SET's first failure, matched by their sign-in marker: the
     * one captured goes, and a newer sign-in in the same slot stays.
     */
    @Test
    void pastTheBoundTheCapturedSignInGoesAndANewerOneInItsPlaceStays() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        byte[] slots = key(30);
        CacheKeyProvider lacking = CacheKeyProvider.of(Map.of("k1", key(31)), "k1", slots);
        CacheKeyProvider newer = CacheKeyProvider.of(Map.of("k1", key(31), "k2", key(32)), "k2", slots);
        CacheKeyProvider both = CacheKeyProvider.of(Map.of("k1", key(31), "k2", key(32)), "k1", slots);
        SessionIndex.Index other = new SessionIndex.Index(store, newer);
        other.add(new SessionIndex.Tracked("P-1", "ada", null, null, null));
        other.add(new SessionIndex.Tracked("P-2", "ada", null, null, null));
        new SessionIndex.Index(store, both).add(new SessionIndex.Tracked("P-3", "ada", null, null, null));
        String p2Before = other.markerOf("P-2");
        assertNotNull(p2Before, "a sign-in carries its marker, readable without the key");
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, lacking, ended);
        java.util.concurrent.atomic.AtomicLong ahead = new java.util.concurrent.atomic.AtomicLong();
        java.lang.reflect.Method clock = SignalsReceiver.class.getDeclaredMethod("clock", java.util.function.LongSupplier.class);
        clock.setAccessible(true);
        clock.invoke(receiver, (java.util.function.LongSupplier) () -> System.currentTimeMillis() + ahead.get());
        try {
            receiver.start();
            queueOnly("jti-captured", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertEquals(Set.of("P-3"), ended);
            assertFalse(refused(receiver, "jti-captured"), "first failure: left for redelivery");

            ahead.set(SignalsReceiver.MAX_REDELIVERY_AGE_MS + 60_000);
            receiver.pollOnce();
            assertTrue(refused(receiver, "jti-captured"), "past the bound: refused");
            assertEquals(1, receiver.retriesPending());

            // ada signs in again in P-2's place before the retry runs.
            other.add(new SessionIndex.Tracked("P-2", "ada", null, null, null));
            assertNotEquals(p2Before, other.markerOf("P-2"), "a new sign-in, a new marker");
            receiver.pollOnce();
            assertEquals(0, receiver.retriesPending(), "the retry is applied");
            assertNull(other.get("P-1"), "the sign-in captured at the first failure is removed");
            assertNotNull(other.get("P-2"), "the newer sign-in in its place stays");
            assertTrue(ended.contains("P-1"));
        } finally {
            receiver.stop();
        }
    }

    /**
     * When the person's list could not be read at the first failure,
     * nothing was captured: past the bound the retry stays pending and
     * deletes nothing. The first listing it can read is the capture, and
     * the session captured then goes, while one listed after it is kept.
     */
    @Test
    void anUnreadListIsCapturedAtTheFirstListingTheRetryCanRead() throws Exception {
        java.util.concurrent.atomic.AtomicInteger failDeletes = new java.util.concurrent.atomic.AtomicInteger();
        SessionStore store = failingDeletes(new SessionStore.Memory(), failDeletes);
        byte[] slots = key(33);
        CacheKeyProvider lacking = CacheKeyProvider.of(Map.of("k1", key(34)), "k1", slots);
        CacheKeyProvider newer = CacheKeyProvider.of(Map.of("k1", key(34), "k2", key(35)), "k2", slots);
        CacheKeyProvider both = CacheKeyProvider.of(Map.of("k1", key(34), "k2", key(35)), "k1", slots);
        SessionIndex.Index other = new SessionIndex.Index(store, newer);
        SessionIndex.Index rewriter = new SessionIndex.Index(store, both);
        other.add(new SessionIndex.Tracked("L-1", "ada", null, null, null));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, lacking, ended);
        java.util.concurrent.atomic.AtomicLong ahead = new java.util.concurrent.atomic.AtomicLong();
        java.lang.reflect.Method clock = SignalsReceiver.class.getDeclaredMethod("clock", java.util.function.LongSupplier.class);
        clock.setAccessible(true);
        clock.invoke(receiver, (java.util.function.LongSupplier) () -> System.currentTimeMillis() + ahead.get());
        try {
            receiver.start();
            queueOnly("jti-unread", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertFalse(refused(receiver, "jti-unread"), "ada's list cannot be read here: left for redelivery");

            ahead.set(SignalsReceiver.MAX_REDELIVERY_AGE_MS + 60_000);
            receiver.pollOnce();
            assertTrue(refused(receiver, "jti-unread"));
            assertEquals(1, receiver.retriesPending());
            receiver.pollOnce();
            assertEquals(1, receiver.retriesPending(), "nothing captured yet: the retry stays pending");
            assertNotNull(other.get("L-1"), "and deletes nothing");

            // Another process writes ada's list under k1: readable here, L-1 still not.
            rewriter.add(new SessionIndex.Tracked("Z-1", "ada", null, null, null));
            rewriter.remove("Z-1");
            failDeletes.set(1);
            receiver.pollOnce();
            assertEquals(1, receiver.retriesPending(), "captured, and its removal failed once");
            assertNotNull(other.get("L-1"));

            // A sign-in listed after the capture, also sealed under k2.
            other.add(new SessionIndex.Tracked("L-3", "ada", null, null, null));
            rewriter.add(new SessionIndex.Tracked("Z-2", "ada", null, null, null));
            rewriter.remove("Z-2");
            receiver.pollOnce();
            assertEquals(0, receiver.retriesPending(), "applied, with no failure for the later sign-in");
            assertNull(other.get("L-1"), "the captured session goes");
            assertNotNull(other.get("L-3"), "the one listed after the capture is kept");
        } finally {
            receiver.stop();
        }
    }

    /**
     * A session sealed under a key this process does not hold: its SET is
     * left for redelivery, neither acknowledged nor refused, and a process
     * holding the key carries it out when the SET comes again.
     */
    @Test
    void aSessionUnderAKeyThisProcessLacksIsLeftForTheProcessThatHasIt() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        byte[] slots = key(17);
        CacheKeyProvider older = CacheKeyProvider.of(Map.of("k1", key(16)), "k1", slots);
        CacheKeyProvider newer = CacheKeyProvider.of(Map.of("k1", key(16), "k2", key(18)), "k2", slots);
        Set<String> endedOld = ConcurrentHashMap.newKeySet();
        Set<String> endedNew = ConcurrentHashMap.newKeySet();
        SignalsReceiver lacking = sharing(store, older, endedOld);
        SignalsReceiver holding = sharing(store, newer, endedNew);
        holding.track(new SessionIndex.Tracked("K-1", "ada", null, null, null));
        try {
            lacking.start();
            queueOnly("jti-key", Events.ACCOUNT_DISABLED, issSub("ada"));
            lacking.pollOnce();
            assertTrue(endedOld.isEmpty());
            assertFalse(acknowledged(lacking, "jti-key"));
            assertFalse(refused(lacking, "jti-key"), "not answered in setErrs");
        } finally {
            lacking.stop();
        }
        assertNotNull(holding.sessionIndex().get("K-1"), "the session is left for the process that has the key");
        try {
            // start polls once, at once: the SET comes again there.
            holding.start();
            assertEquals(Set.of("K-1"), endedNew, "the redelivery reaches the process holding the key");
            assertNull(holding.sessionIndex().get("K-1"));
            assertTrue(acknowledged(holding, "jti-key"));
        } finally {
            holding.stop();
        }
    }

    /**
     * onEndSessions throwing changes nothing but the event's {@code ended}:
     * both sessions are removed from the index, and the SET is acknowledged.
     */
    @Test
    void aThrowingOnEndSessionsStillRemovesTheSessionsAndAcknowledgesTheSet() throws Exception {
        List<List<String>> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.base, (ids, event) -> {
            told.add(List.copyOf(ids));
            throw new IllegalStateException("the application failed");
        }, Map.of(), null, 60_000L);
        receiver.setOnError(line -> { });
        receiver.setAddSubjects(false);
        receiver.track(new SessionIndex.Tracked("E-1", "ada", null, null, null));
        receiver.track(new SessionIndex.Tracked("E-2", "ada", null, null, null));
        Field ack = SignalsReceiver.class.getDeclaredField("ack");
        Field errs = SignalsReceiver.class.getDeclaredField("errs");
        ack.setAccessible(true);
        errs.setAccessible(true);
        try {
            receiver.start();
            queueOnly("jti-throws", Events.ACCOUNT_DISABLED, issSub("ada"));
            receiver.pollOnce();
            assertEquals(List.of(List.of("E-1", "E-2")), told);
            assertNull(receiver.sessionIndex().get("E-1"));
            assertNull(receiver.sessionIndex().get("E-2"));
            assertTrue(((List<?>) ack.get(receiver)).contains("jti-throws"), "the SET is acknowledged");
            assertFalse(((Map<?, ?>) errs.get(receiver)).containsKey("jti-throws"));
        } finally {
            receiver.stop();
        }
    }

    /**
     * An account-wide event ends every session of the person, even when
     * its subject also names one provider session.
     */
    @Test
    void anAccountWideEventEndsEverySessionOfThePerson() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(21)), "k1", key(22));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, keys, ended);
        receiver.endOn(List.of(Events.ACCOUNT_DISABLED, Events.CREDENTIAL_CHANGE));
        receiver.track(new SessionIndex.Tracked("W-1", "ada", null, "sid-1", null));
        receiver.track(new SessionIndex.Tracked("W-2", "ada", null, "sid-2", null));
        try {
            receiver.start();
            Map<String, Object> complex = Map.of("format", "complex", "user", issSub("ada"), "session", Map.of("format", "opaque", "id", "sid-1"));
            queueOnly("jti-account", Events.CREDENTIAL_CHANGE, complex);
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        assertEquals(Set.of("W-1", "W-2"), ended);
        assertNull(receiver.sessionIndex().get("W-1"));
        assertNull(receiver.sessionIndex().get("W-2"));
    }

    /**
     * An account-wide event whose subject names only a provider session
     * ends every session of the person who owns it.
     */
    @Test
    void anAccountWideEventNamingOnlyASessionEndsEverySessionOfItsOwner() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(25)), "k1", key(26));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, keys, ended);
        receiver.endOn(List.of(Events.ACCOUNT_DISABLED, Events.CREDENTIAL_CHANGE));
        receiver.track(new SessionIndex.Tracked("X-1", "ada", null, "sid-9", null));
        receiver.track(new SessionIndex.Tracked("X-2", "ada", null, "sid-10", null));
        receiver.track(new SessionIndex.Tracked("X-3", "bob", null, "sid-11", null));
        try {
            receiver.start();
            Map<String, Object> sidOnly = Map.of("format", "complex", "session", Map.of("format", "opaque", "id", "sid-9"));
            queueOnly("jti-sid-only", Events.CREDENTIAL_CHANGE, sidOnly);
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        assertEquals(Set.of("X-1", "X-2"), ended, "every session of the owner, and no one else's");
        assertNotNull(receiver.sessionIndex().get("X-3"));
    }

    /** An email is matched only when verified: an unverified one is neither indexed nor matched. */
    @Test
    void anEmailIsMatchedOnlyWhenVerified() throws Exception {
        Subject.Person unverified = new Subject.Person("urn:uuid:eve", Map.of("email", "eve@example.com", "email_verified", false),
                true, null, null, "eve@example.com", null, null, null);
        Subject.Person unstated = new Subject.Person("urn:uuid:mal", Map.of("email", "eve@example.com"),
                true, null, null, "eve@example.com", null, null, null);
        Subject.Person verified = new Subject.Person("urn:uuid:ada", Map.of("email", "ada@example.com", "email_verified", true),
                true, null, null, "ada@example.com", null, null, null);
        assertFalse(unverified.emailVerified());
        assertFalse(unstated.emailVerified());
        assertTrue(verified.emailVerified());
        assertNull(SessionIndex.fromPerson("E-u", unverified, null).email, "an unverified email is not indexed");
        assertNull(SessionIndex.fromPerson("E-n", unstated, null).email);
        assertEquals("ada@example.com", SessionIndex.fromPerson("E-v", verified, null).email);

        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(36)), "k1", key(37));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver receiver = sharing(store, keys, ended);
        receiver.track(SessionIndex.fromPerson("E-u", unverified, null));
        receiver.track(SessionIndex.fromPerson("E-n", unstated, null));
        receiver.track(SessionIndex.fromPerson("E-v", verified, null));
        assertTrue(receiver.sessionIndex().byEmail("eve@example.com").isEmpty());
        try {
            receiver.start();
            queueOnly("jti-eve", Events.ACCOUNT_DISABLED, Map.of("format", "email", "email", "eve@example.com"));
            receiver.pollOnce();
            assertTrue(ended.isEmpty(), "an unverified email matches no session");
            queueOnly("jti-ada", Events.ACCOUNT_DISABLED, Map.of("format", "email", "email", "Ada@Example.com"));
            receiver.pollOnce();
        } finally {
            receiver.stop();
        }
        assertEquals(Set.of("E-v"), ended, "a verified one still matches");
        assertNotNull(receiver.sessionIndex().get("E-u"));
        assertNotNull(receiver.sessionIndex().get("E-n"));
    }

    @Test
    void anEventThatDoesNotEndASessionLeavesTheStoreAlone() throws Exception {
        SessionStore.Memory store = new SessionStore.Memory();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(7)), "k1", key(8));
        Set<String> ended = ConcurrentHashMap.newKeySet();
        SignalsReceiver b = sharing(store, keys, ended);
        b.track(new SessionIndex.Tracked("B-1", "ada", null, null, null));
        int before = store.size();
        try {
            b.start();
            queueOnly("jti-enabled", Events.ACCOUNT_ENABLED, issSub("ada"));
            b.pollOnce();
        } finally {
            b.stop();
        }
        assertTrue(ended.isEmpty());
        assertEquals(before, store.size());
        assertNotNull(b.sessionIndex().get("B-1"));
    }

    @Test
    void revocationRacingTrackingAcrossTwoProcessesLosesNothing() throws Exception {
        for (int round = 0; round < 5; round++) {
            SessionStore.Memory store = new SessionStore.Memory();
            CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key(11)), "k1", key(12));
            Set<String> ended = ConcurrentHashMap.newKeySet();
            SignalsReceiver a = sharing(store, keys, ConcurrentHashMap.newKeySet());
            SignalsReceiver b = sharing(store, keys, ended);
            for (int i = 0; i < 20; i++) a.track(new SessionIndex.Tracked("ada-" + i, "ada", null, null, null));
            try {
                emptyTheQueue();
                b.start();
                queueOnly("jti-race-" + round, Events.SESSIONS_REVOKED, issSub("ada"));
                CyclicBarrier barrier = new CyclicBarrier(9);
                List<Callable<Object>> tasks = new ArrayList<>();
                for (int t = 0; t < 8; t++) {
                    int me = t;
                    tasks.add(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        for (int i = 0; i < 10; i++) a.track(new SessionIndex.Tracked("bob-" + me + "-" + i, "bob", null, null, null));
                        return null;
                    });
                }
                tasks.add(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    b.pollOnce();
                    return null;
                });
                List<Future<Object>> futures = new ArrayList<>();
                for (Callable<Object> task : tasks) futures.add(pool.submit(task));
                for (Future<Object> future : futures) future.get(30, TimeUnit.SECONDS);
            } finally {
                b.stop();
            }
            assertEquals(20, ended.size(), "round " + round);
            assertTrue(a.sessionIndex().byPerson("ada").isEmpty());
            assertEquals(80, b.sessionIndex().byPerson("bob").size(), "round " + round);
        }
    }
}
