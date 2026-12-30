// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.ssf.Events;
import com.iyasec.gnap.ssf.Jws;
import com.iyasec.gnap.ssf.SessionIndex;
import com.iyasec.gnap.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SsfTest {
    @org.junit.jupiter.api.io.TempDir
    Path tempDir;

    static KeyPair pair;
    static KeyPair other;
    static Map<String, Object> jwk;
    static HttpServer server;
    static String base;
    static final Map<String, String> queue = new LinkedHashMap<>();
    static final List<String> acked = new ArrayList<>();
    static final Map<String, Object> errs = new LinkedHashMap<>();
    static final List<Map<String, Object>> streams = new ArrayList<>();
    static int created;
    static String authorization = "";
    /** An Authorization value the transmitter now answers 401 to: a revoked grant. */
    static volatile String refused = "";
    static final List<Map<String, Object>> signed = new ArrayList<>();
    static boolean subjectEndpoints;
    static int subjectStatus = 204;
    static final List<Map<String, Object>> subjectCalls = new ArrayList<>();
    /** Set, a poll waits on it: a poll in flight. */
    static volatile java.util.concurrent.CountDownLatch pollBlock;
    static volatile java.util.concurrent.CountDownLatch pollEntered = new java.util.concurrent.CountDownLatch(0);
    /** Set, a poll is answered with this body instead. */
    static volatile String pollAnswer;

    @BeforeAll
    static void up() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pair = generator.generateKeyPair();
        other = generator.generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) pair.getPublic();
        jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("n", Json.b64url(unsigned(publicKey.getModulus())));
        jwk.put("e", Json.b64url(unsigned(publicKey.getPublicExponent())));
        jwk.put("kid", "k1");
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            authorization = exchange.getRequestHeaders().getFirst("Authorization");
            if (authorization == null) authorization = "";
            boolean accepted = ("GNAP app-token".equals(authorization) || "GNAP app-token-2".equals(authorization))
                    && !authorization.equals(refused);
            if (!accepted && !"/.well-known/ssf-configuration".equals(path) && !path.startsWith("/jwks")) {
                send(exchange, 401, Json.dumps(Map.of("error", "invalid_token")));
                return;
            }
            if ("/.well-known/ssf-configuration".equals(path)) {
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("issuer", base);
                doc.put("jwks_uri", base + "/jwks");
                doc.put("configuration_endpoint", base + "/ssf/stream");
                doc.put("verification_endpoint", base + "/ssf/verify");
                doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
                if (subjectEndpoints) {
                    doc.put("add_subject_endpoint", base + "/ssf/subjects:add");
                    doc.put("remove_subject_endpoint", base + "/ssf/subjects:remove");
                }
                send(exchange, 200, Json.dumps(doc));
                return;
            }
            if ("/jwks".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of("keys", List.of(jwk))));
                return;
            }
            if ("/ssf/stream".equals(path) && "GET".equals(exchange.getRequestMethod())) {
                send(exchange, 200, Json.dumps(streams));
                return;
            }
            if ("/ssf/stream".equals(path) && "POST".equals(exchange.getRequestMethod())) {
                Map<String, Object> body = Json.map(Json.parse(text));
                created += 1;
                Map<String, Object> delivery = Json.map(body.get("delivery"));
                Map<String, Object> stream = new LinkedHashMap<>();
                stream.put("stream_id", "s" + created);
                stream.put("iss", base);
                stream.put("aud", "my-app");
                stream.put("delivery", Map.of("method", delivery.get("method"), "endpoint_url", base + "/ssf/poll/s" + created));
                stream.put("events_requested", body.get("events_requested"));
                stream.put("events_delivered", body.get("events_requested"));
                streams.add(stream);
                send(exchange, 201, Json.dumps(stream));
                return;
            }
            if ("/ssf/stream".equals(path) && "PATCH".equals(exchange.getRequestMethod())) {
                Map<String, Object> body = Json.map(Json.parse(text.isBlank() ? "{}" : text));
                String id = body == null ? "" : String.valueOf(body.get("stream_id"));
                Map<String, Object> found = null;
                for (Map<String, Object> one : streams) if (id.equals(String.valueOf(one.get("stream_id")))) found = one;
                if (found == null) {
                    send(exchange, 404, "{}");
                    return;
                }
                if (body != null && body.get("events_requested") != null) found.put("events_requested", body.get("events_requested"));
                if (!found.containsKey("delivery")) found.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", base + "/ssf/poll/" + id));
                send(exchange, 200, Json.dumps(found));
                return;
            }
            if (subjectEndpoints && ("/ssf/subjects:add".equals(path) || "/ssf/subjects:remove".equals(path))) {
                Map<String, Object> call = new LinkedHashMap<>();
                call.put("path", path);
                call.put("body", text);
                subjectCalls.add(call);
                if (subjectStatus == 204) {
                    exchange.sendResponseHeaders(204, -1);
                    exchange.close();
                    return;
                }
                send(exchange, subjectStatus, "{}");
                return;
            }
            if ("/ssf/verify".equals(path)) {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if (path.startsWith("/ssf/poll/")) {
                java.util.concurrent.CountDownLatch block = pollBlock;
                if (block != null) {
                    pollEntered.countDown();
                    try {
                        block.await(10, java.util.concurrent.TimeUnit.SECONDS);
                    } catch (InterruptedException err) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (pollAnswer != null) {
                    send(exchange, 200, pollAnswer);
                    return;
                }
                Map<String, Object> body = Json.map(Json.parse(text.isBlank() ? "{}" : text));
                if (body.get("ack") instanceof List<?> list) for (Object jti : list) {
                    acked.add(String.valueOf(jti));
                    queue.remove(String.valueOf(jti));
                }
                if (body.get("setErrs") instanceof Map<?, ?> setErrs) {
                    for (Map.Entry<?, ?> entry : setErrs.entrySet()) {
                        errs.put(String.valueOf(entry.getKey()), entry.getValue());
                        queue.remove(String.valueOf(entry.getKey()));
                    }
                }
                send(exchange, 200, Json.dumps(Map.of("sets", new LinkedHashMap<>(queue), "moreAvailable", false)));
                return;
            }
            send(exchange, 404, Json.dumps(Map.of("error", "not_found")));
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    static void down() {
        if (server != null) server.stop(0);
    }

    @Test
    void verifiesASetAndRefusesAnotherKey() throws Exception {
        assertEquals(Map.of("a", 1), Jws.verify(jws(Map.of("a", 1), pair, null), List.of(jwk)).get("payload"));
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(jws(Map.of("a", 1), other, null), List.of(jwk))).getMessage().contains("does not verify"));
        Map<String, Object> nope = Map.of("alg", "RS256", "kid", "nope");
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(jws(Map.of("a", 1), pair, nope), List.of(jwk))).getMessage().contains("kid nope"));
        assertTrue(assertThrows(GnapError.class, () -> Jws.verify(jws(Map.of("a", 1), pair, Map.of("alg", "none")), List.of(jwk))).getMessage().contains("does not verify"));
    }

    @Test
    void readsSubjectForms() {
        assertEquals("https://schemas.openid.net/secevent/caep/event-type/session-revoked", Events.SESSION_REVOKED);
        assertEquals("https://schemas.openid.net/secevent/risc/event-type/credential-compromise", Events.CREDENTIAL_COMPROMISE);
        assertEquals(Map.of("person", "urn:uuid:a", "idp_session", "S1"), Events.subjectOf(Map.of(
                "format", "complex",
                "user", Map.of("format", "iss_sub", "iss", "https://i", "sub", "urn:uuid:a"),
                "session", Map.of("format", "opaque", "id", "S1")), "https://i"));
        assertEquals(Map.of(), Events.subjectOf(Map.of("format", "iss_sub", "iss", "https://other", "sub", "urn:uuid:a"), "https://i"));
        assertEquals(Map.of("email", "A@x.com"), Events.subjectOf(Map.of("format", "email", "email", "A@x.com"), "https://i"));
    }

    @Test
    void pollsWithTheGnapTokenAndAcknowledges() throws Exception {
        List<List<String>> ended = new ArrayList<>();
        List<SignalsReceiver.Event> seen = new ArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(base, (ids, event) -> ended.add(ids), null, request -> {
            signed.add(request);
            return Map.of("authorization", "GNAP app-token");
        }, 60_000L);
        receiver.on("*", seen::add);
        receiver.start();
        receiver.stop();
        assertEquals(1, created);
        assertEquals("GNAP app-token", authorization);
        assertEquals("s1", receiver.stream().get("stream_id"));
        Map<String, Object> create = signed.stream().filter(item -> "POST".equals(item.get("method")) && String.valueOf(item.get("url")).endsWith("/ssf/stream")).findFirst().orElseThrow();
        assertTrue(String.valueOf(create.get("body")).contains("\"delivery\""));
        receiver.track(new SessionIndex.Tracked("L-a1", "urn:uuid:alice", "alice@example.com", "IDP-A1", null));
        receiver.track(new SessionIndex.Tracked("L-a2", "urn:uuid:alice", "alice@example.com", "IDP-A2", null));
        receiver.track(new SessionIndex.Tracked("L-b1", "urn:uuid:bob", "bob@example.com", "IDP-B1", null));
        String revoked = deliver(Events.SESSION_REVOKED, Map.of(
                "format", "complex",
                "user", Map.of("format", "iss_sub", "iss", base, "sub", "urn:uuid:alice"),
                "session", Map.of("format", "opaque", "id", "IDP-A1")), null, pair);
        deliver(Events.CREDENTIAL_CHANGE, Map.of("format", "iss_sub", "iss", base, "sub", "urn:uuid:bob"), Map.of("credential_type", "password"), pair);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-a1")), ended);
        assertEquals(2, seen.size());
        assertTrue(seen.get(0).ended);
        assertEquals(Events.CREDENTIAL_CHANGE, seen.get(1).type);
        assertFalse(seen.get(1).ended);
        Map<String, Object> poll = signed.stream().filter(item -> String.valueOf(item.get("url")).contains("/ssf/poll/")).findFirst().orElseThrow();
        assertEquals("POST", poll.get("method"));
        assertTrue(String.valueOf(poll.get("body")).contains("maxEvents"));
        receiver.pollOnce();
        assertEquals(revoked, acked.get(0));
        String bad = deliver(Events.ACCOUNT_DISABLED, Map.of("format", "email", "email", "alice@example.com"), null, other);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals("invalid_key", Json.map(errs.get(bad)).get("err"));
        receiver.verify("abc");
        receiver.stop();
    }

    @Test
    void aRefusedGrantIsReportedAndTheNextPollUsesANewOne() throws Exception {
        java.util.concurrent.atomic.AtomicReference<String> grant = new java.util.concurrent.atomic.AtomicReference<>("GNAP app-token");
        java.util.concurrent.atomic.AtomicInteger requested = new java.util.concurrent.atomic.AtomicInteger();
        List<SignalsReceiver.Unauthorized> told = new ArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(base, (ids, event) -> { }, null, request -> {
            String held = grant.get();
            if (held == null) {
                // The application's cached grant was dropped: it requests a new one.
                requested.incrementAndGet();
                grant.compareAndSet(null, "GNAP app-token-2");
                held = grant.get();
            }
            return Map.of("authorization", held);
        }, 60_000L);
        receiver.setOnUnauthorized(refusal -> {
            told.add(refusal);
            grant.compareAndSet(refusal.authorization(), null);
        });
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        try {
            receiver.start();
            receiver.pollOnce();
            refused = "GNAP app-token";
            GnapError err = assertThrows(GnapError.class, receiver::pollOnce);
            assertTrue(err.getMessage().contains("401"));
            assertEquals(1, told.size());
            assertEquals(401, told.get(0).status());
            assertEquals("POST", told.get(0).method());
            assertTrue(told.get(0).url().contains("/ssf/poll/"));
            assertEquals("GNAP app-token", told.get(0).authorization());
            assertEquals(0, requested.get());
            assertFalse(receiver.pollOnce());
            assertEquals(1, requested.get());
            assertEquals("GNAP app-token-2", authorization);
            assertEquals(1, told.size());
        } finally {
            refused = "";
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    @Test
    void aThrowingUnauthorizedCallbackDoesNotHideThePollFailure() throws Exception {
        SignalsReceiver receiver = new SignalsReceiver(base, (ids, event) -> { }, null,
                request -> Map.of("authorization", "GNAP app-token"), 60_000L);
        receiver.setOnUnauthorized(refusal -> { throw new IllegalStateException("callback failed"); });
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        try {
            receiver.start();
            refused = "GNAP app-token";
            GnapError err = assertThrows(GnapError.class, receiver::pollOnce);
            assertTrue(err.getMessage().contains("401"));
        } finally {
            refused = "";
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    @Test
    void addAndRemoveSubjectForPeopleAndNotForAnExpiredFind() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        subjectEndpoints = true;
        subjectCalls.clear();
        streams.clear();
        try {
            SignalsReceiver receiver = receiver();
            SessionIndex.Tracked alice = new SessionIndex.Tracked("L-a", "urn:uuid:alice", "Alice@Example.com", null, null);
            receiver.track(alice);
            receiver.start();
            assertEquals(1, subjectCalls.size());
            assertTrue(String.valueOf(subjectCalls.get(0).get("path")).endsWith("/ssf/subjects:add"));
            assertTrue(String.valueOf(subjectCalls.get(0).get("body")).contains("\"format\":\"iss_sub\""));
            assertTrue(String.valueOf(subjectCalls.get(0).get("body")).contains("urn:uuid:alice"));
            assertFalse(String.valueOf(subjectCalls.get(0).get("body")).contains("opaque"));
            receiver.track(alice);
            assertEquals(1, subjectCalls.size());
            receiver.track(new SessionIndex.Tracked("L-a2", "urn:uuid:alice", "Alice@Example.com", null, null));
            assertEquals(1, subjectCalls.size());
            receiver.untrack("L-a");
            assertEquals(1, subjectCalls.size());
            receiver.untrack("L-a2");
            assertEquals(2, subjectCalls.size());
            assertTrue(String.valueOf(subjectCalls.get(1).get("path")).endsWith("/ssf/subjects:remove"));
            assertFalse(String.valueOf(subjectCalls.get(1).get("body")).contains("verified"));
            receiver.stop();
        } finally {
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    /**
     * A re-track that fails after it took the session it replaced out of the
     * index leaves that person tracked nowhere: Remove Subject is still sent
     * for them, and the failure reaches the caller.
     */
    @Test
    void aFailedRetrackThatLostTheOldSessionRemovesItsSubject() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        subjectEndpoints = true;
        subjectCalls.clear();
        streams.clear();
        java.util.concurrent.atomic.AtomicBoolean failLists = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean stored = new java.util.concurrent.atomic.AtomicBoolean();
        com.iyasec.gnap.ssf.SessionStore.Memory inner = new com.iyasec.gnap.ssf.SessionStore.Memory();
        com.iyasec.gnap.ssf.SessionStore store = new com.iyasec.gnap.ssf.SessionStore() {
            @Override public String get(String key) { return inner.get(key); }
            @Override public void put(String key, String value) { inner.put(key, value); }
            @Override public void remove(String key) { inner.remove(key); }
            @Override public List<String> keys(String prefix) { return inner.keys(prefix); }
            @Override public boolean compareAndSet(String key, String expected, String next) {
                if (failLists.get()) {
                    if (key.startsWith("session/")) {
                        stored.set(next != null);
                    } else if (stored.get()) {
                        return false;
                    }
                }
                return inner.compareAndSet(key, expected, next);
            }
        };
        try {
            SignalsReceiver receiver = receiver();
            receiver.useSessionIndex(new SessionIndex.Index(store, CacheKeyProvider.random()));
            receiver.track(new SessionIndex.Tracked("L-a", "urn:uuid:alice", null, null, null));
            receiver.start();
            assertEquals(1, subjectCalls.size());
            failLists.set(true);
            GnapError err = assertThrows(GnapError.class,
                    () -> receiver.track(new SessionIndex.Tracked("L-a", "urn:uuid:bob", null, null, null)));
            assertEquals("cache", err.code);
            failLists.set(false);
            assertEquals(2, subjectCalls.size());
            assertTrue(String.valueOf(subjectCalls.get(1).get("path")).endsWith("/ssf/subjects:remove"));
            assertTrue(String.valueOf(subjectCalls.get(1).get("body")).contains("urn:uuid:alice"));
            receiver.stop();
        } finally {
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    @Test
    void aReusedStreamGainsTheEventsItLacks() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        streams.clear();
        try {
            Map<String, Object> prior = new LinkedHashMap<>();
            prior.put("stream_id", "kept");
            prior.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", base + "/ssf/poll/kept"));
            prior.put("events_requested", List.of(Events.CREDENTIAL_CHANGE));
            prior.put("events_delivered", List.of(Events.CREDENTIAL_CHANGE));
            streams.add(prior);
            SignalsReceiver receiver = receiver();
            receiver.start();
            receiver.stop();
            assertEquals("kept", receiver.stream().get("stream_id"));
            // The parsed array's text escapes slashes, so match the event value itself.
            Object requested = receiver.stream().get("events_requested");
            assertTrue(requested instanceof List<?> events && events.contains(Events.SESSION_REVOKED), String.valueOf(requested));
            assertEquals(savedCreated, created);
        } finally {
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    @Test
    void aReceiverNamesTheApplicationItsPepHearsAbout() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        subjectEndpoints = true;
        subjectCalls.clear();
        streams.clear();
        Path dir = Files.createTempDirectory("gnap-pep-ssf");
        try {
            X509Gen.KeyPairPem client = X509Gen.createSelfSigned("app");
            X509Gen.KeyPairPem pepKey = X509Gen.createSelfSigned("pep");
            Path keyFile = dir.resolve("pep.pem");
            Files.writeString(keyFile, pepKey.privateKeyPem);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", "pep-test");
            pep.put("mode", "central");
            pep.put("assertionKey", keyFile.toString());
            pep.put("pdpUrl", "https://sts.example");
            pep.put("permitCacheMs", 1000);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("grantEndpoint", "https://sts.example/realm/acme/gnap");
            body.put("application", "shop");
            body.put("privateKey", client.privateKeyPem);
            body.put("keyProof", "httpsig");
            body.put("pep", pep);
            Config.Resolved resolved = Config.resolve(body, dir);
            SignalsReceiver receiver = receiver();
            receiver.usePep(resolved.pep);
            receiver.track(new SessionIndex.Tracked("L-a", "urn:uuid:alice", "alice@example.com", null, null));
            receiver.start();
            assertTrue(subjectCalls.size() >= 2, String.valueOf(subjectCalls));
            String first = String.valueOf(subjectCalls.get(0).get("body"));
            assertTrue(first.contains("\"format\":\"opaque\""));
            assertTrue(first.contains("\"id\":\"shop\""));
            assertTrue(String.valueOf(subjectCalls.get(1).get("body")).contains("urn:uuid:alice"));
            receiver.untrack("L-a");
            boolean removedApplication = false;
            for (Map<String, Object> call : subjectCalls) {
                if (String.valueOf(call.get("path")).endsWith(":remove") && String.valueOf(call.get("body")).contains("opaque")) {
                    removedApplication = true;
                }
            }
            assertFalse(removedApplication);
            receiver.stop();
        } finally {
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    /**
     * A poll in flight when {@code stop()} runs must not report the stream
     * up after {@code stop()} reported it down. Rust joins the poll thread
     * before it sets the PEP's event stream to down.
     */
    @Test
    void stopWaitsForAPollInFlightAndLeavesThePepsStreamDown() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        streams.clear();
        Path dir = Files.createTempDirectory("gnap-pep-stop");
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        try {
            X509Gen.KeyPairPem client = X509Gen.createSelfSigned("app");
            X509Gen.KeyPairPem pepKey = X509Gen.createSelfSigned("pep");
            Path keyFile = dir.resolve("pep.pem");
            Files.writeString(keyFile, pepKey.privateKeyPem);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", "pep-stop");
            pep.put("mode", "central");
            pep.put("assertionKey", keyFile.toString());
            pep.put("pdpUrl", "https://sts.example");
            pep.put("permitCacheMs", 1000);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("grantEndpoint", "https://sts.example/realm/acme/gnap");
            body.put("application", "shop");
            body.put("privateKey", client.privateKeyPem);
            body.put("keyProof", "httpsig");
            body.put("pep", pep);
            Config.Resolved resolved = Config.resolve(body, dir);
            SignalsReceiver receiver = new SignalsReceiver(base, (ids, event) -> { }, null,
                    request -> Map.of("authorization", "GNAP app-token"), 50L);
            receiver.usePep(resolved.pep);
            receiver.start();
            assertEquals(com.iyasec.pep.EventStream.REQUESTED, resolved.pep.status().eventStream);

            pollEntered = new java.util.concurrent.CountDownLatch(1);
            pollBlock = release;
            assertTrue(pollEntered.await(10, java.util.concurrent.TimeUnit.SECONDS), "a scheduled poll reached the transmitter");
            Thread stopper = new Thread(receiver::stop, "stopper");
            stopper.start();
            stopper.join(300);
            assertTrue(stopper.isAlive(), "stop() waits for the poll in flight");
            pollBlock = null;
            release.countDown();
            stopper.join(10_000);
            assertFalse(stopper.isAlive());
            Thread.sleep(200);
            assertEquals(com.iyasec.pep.EventStream.DOWN, resolved.pep.status().eventStream);
            receiver.pollOnce();
            assertEquals(com.iyasec.pep.EventStream.DOWN, resolved.pep.status().eventStream, "a poll after stop() reports nothing");
        } finally {
            pollBlock = null;
            release.countDown();
            restoreTransmitter(savedStreams, savedCreated);
        }
    }

    /** The stub's queue, acknowledgements and errors, put back so other tests see what they made. */
    private static final class Saved {
        final Map<String, String> queued = new LinkedHashMap<>(queue);
        final List<String> ack = new ArrayList<>(acked);
        final Map<String, Object> errors = new LinkedHashMap<>(errs);

        void restore() {
            queue.clear();
            queue.putAll(queued);
            acked.clear();
            acked.addAll(ack);
            errs.clear();
            errs.putAll(errors);
        }
    }

    /** Polls the stub has answered; the headers function below counts them. */
    private static SignalsReceiver injecting(long interval, java.util.concurrent.atomic.AtomicInteger polls,
            java.util.function.Supplier<Throwable> fault) {
        return new SignalsReceiver(base, (ids, event) -> { }, null, request -> {
            if (String.valueOf(request.get("url")).contains("/ssf/poll/")) {
                polls.incrementAndGet();
                Throwable thrown = fault.get();
                if (thrown instanceof Error error) throw error;
                if (thrown != null) sneaky(thrown);
            }
            return Map.of("authorization", "GNAP app-token");
        }, interval);
    }

    /** An embedded PEP that wants the stream's events, so the receiver reports its stream to it. */
    private static com.iyasec.pep.Pep pep(Path dir, String name) throws Exception {
        X509Gen.KeyPairPem client = X509Gen.createSelfSigned("app");
        X509Gen.KeyPairPem pepKey = X509Gen.createSelfSigned("pep");
        Path keyFile = dir.resolve("pep.pem");
        Files.writeString(keyFile, pepKey.privateKeyPem);
        Map<String, Object> pep = new LinkedHashMap<>();
        pep.put("name", name);
        pep.put("mode", "central");
        pep.put("assertionKey", keyFile.toString());
        pep.put("pdpUrl", "https://sts.example");
        pep.put("permitCacheMs", 1000);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grantEndpoint", "https://sts.example/realm/acme/gnap");
        body.put("application", "shop");
        body.put("privateKey", client.privateKeyPem);
        body.put("keyProof", "httpsig");
        body.put("pep", pep);
        return Config.resolve(body, dir).pep;
    }

    private static void await(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        await(condition, what, 10_000);
    }

    private static void await(java.util.function.BooleanSupplier condition, String what, long ms) throws InterruptedException {
        long deadline = System.currentTimeMillis() + ms;
        while (!condition.getAsBoolean()) {
            assertTrue(System.currentTimeMillis() < deadline, what);
            Thread.sleep(10);
        }
    }

    @Test
    void anErrorInAPollReachesEveryWaiterAsAnError() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger failing = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean blockOnce = new java.util.concurrent.atomic.AtomicBoolean();
        SignalsReceiver receiver = injecting(60_000L, polls, () -> {
            if (failing.getAndUpdate(n -> Math.max(0, n - 1)) == 0) return null;
            if (blockOnce.compareAndSet(true, false)) {
                entered.countDown();
                try {
                    release.await(10, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException err) {
                    Thread.currentThread().interrupt();
                }
            }
            return new AssertionError("injected");
        });
        try {
            receiver.start();
            failing.set(2);
            blockOnce.set(true);
            java.util.concurrent.atomic.AtomicReference<Throwable> first = new java.util.concurrent.atomic.AtomicReference<>();
            java.util.concurrent.atomic.AtomicReference<Throwable> second = new java.util.concurrent.atomic.AtomicReference<>();
            Thread owner = caller(receiver, first, "owner");
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS), "the first poll is in flight");
            Thread waiter = caller(receiver, second, "waiter");
            await(() -> waiter.getState() == Thread.State.WAITING, "the second caller waits on the poll in flight");
            release.countDown();
            owner.join(10_000);
            waiter.join(10_000);
            assertFalse(owner.isAlive() || waiter.isAlive(), "no caller hangs");
            for (Throwable err : List.of(first.get(), second.get())) {
                GnapError gnap = assertInstanceOfGnap(err);
                assertEquals("ssf", gnap.code);
                assertTrue(gnap.getCause() instanceof AssertionError, String.valueOf(gnap.getCause()));
            }
            failing.set(0);
            assertFalse(receiver.pollOnce(), "a poll after the failure succeeds");
        } finally {
            release.countDown();
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    /** Throws a checked exception the compiler does not see, as Kotlin or a proxy can. */
    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneaky(Throwable err) throws T {
        throw (T) err;
    }

    /** Starts a thread that calls pollOnce and keeps what it threw. */
    private static Thread caller(SignalsReceiver receiver, java.util.concurrent.atomic.AtomicReference<Throwable> thrown, String name) {
        Thread thread = new Thread(() -> {
            try {
                receiver.pollOnce();
            } catch (Throwable err) {
                thrown.set(err);
            }
        }, name);
        thread.start();
        return thread;
    }

    @Test
    void aCheckedExceptionThrownSneakilyReachesTheWaiters() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean fail = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        SignalsReceiver receiver = injecting(60_000L, polls, () -> {
            if (!fail.getAndSet(false)) return null;
            entered.countDown();
            try {
                release.await(10, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException err) {
                Thread.currentThread().interrupt();
            }
            return new java.io.IOException("injected");
        });
        try {
            receiver.start();
            fail.set(true);
            java.util.concurrent.atomic.AtomicReference<Throwable> first = new java.util.concurrent.atomic.AtomicReference<>();
            java.util.concurrent.atomic.AtomicReference<Throwable> second = new java.util.concurrent.atomic.AtomicReference<>();
            Thread owner = caller(receiver, first, "owner");
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS), "the poll is in flight");
            Thread waiter = caller(receiver, second, "waiter");
            await(() -> waiter.getState() == Thread.State.WAITING, "the second caller waits on the poll in flight");
            release.countDown();
            owner.join(10_000);
            waiter.join(10_000);
            assertFalse(owner.isAlive() || waiter.isAlive(), "no caller hangs");
            for (Throwable err : List.of(first.get(), second.get())) {
                GnapError gnap = assertInstanceOfGnap(err);
                assertTrue(gnap.getCause() instanceof java.io.IOException, String.valueOf(gnap.getCause()));
            }
        } finally {
            release.countDown();
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aPollIntervalThatIsNotPositiveIsRefused() {
        for (long interval : new long[] {0L, -1L, Long.MIN_VALUE}) {
            GnapError err = assertThrows(GnapError.class, () -> new SignalsReceiver(base, (ids, event) -> { }, null, null, interval));
            assertEquals("config", err.code);
        }
        new SignalsReceiver(base, (ids, event) -> { }, null, null, null);
        new SignalsReceiver(base, (ids, event) -> { }, null, null, 1L);
    }

    private static GnapError assertInstanceOfGnap(Throwable err) {
        assertTrue(err instanceof GnapError, String.valueOf(err));
        return (GnapError) err;
    }

    @Test
    void thePollLoopKeepsPollingAfterAnError() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger failing = new java.util.concurrent.atomic.AtomicInteger(3);
        SignalsReceiver receiver = injecting(20L, polls, () ->
                failing.getAndUpdate(n -> Math.max(0, n - 1)) > 0 ? new AssertionError("injected") : null);
        try {
            receiver.start();
            // Each failed poll backs off at least SignalsReceiver.MIN_BACKOFF_MS.
            await(() -> failing.get() == 0 && polls.get() >= 6, "the loop polled again after three failed polls", 30_000);
        } finally {
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aVirtualMachineErrorStopsThePollLoop() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger vm = new java.util.concurrent.atomic.AtomicInteger();
        SignalsReceiver receiver = injecting(20L, polls, () ->
                vm.getAndUpdate(n -> Math.max(0, n - 1)) > 0 ? new OutOfMemoryError("injected") : null);
        com.iyasec.pep.Pep pep = pep(tempDir, "pep-vm-loop");
        receiver.usePep(pep);
        try {
            receiver.start();
            assertEquals(com.iyasec.pep.EventStream.REQUESTED, pep.status().eventStream);
            await(() -> polls.get() >= 2, "the loop is polling");
            vm.set(1);
            await(() -> !receiver.isRunning(), "the loop stopped the receiver");
            assertEquals(0, vm.get(), "a scheduled poll met the error");
            assertEquals(com.iyasec.pep.EventStream.DOWN, pep.status().eventStream);
        } finally {
            receiver.stop();
            pep.close();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aVirtualMachineErrorInAPollIsRethrownToTheCallerAndEveryWaiter() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean fail = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        OutOfMemoryError injected = new OutOfMemoryError("injected");
        SignalsReceiver receiver = injecting(60_000L, polls, () -> {
            if (!fail.getAndSet(false)) return null;
            entered.countDown();
            try {
                release.await(10, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException err) {
                Thread.currentThread().interrupt();
            }
            return injected;
        });
        com.iyasec.pep.Pep pep = pep(tempDir, "pep-vm-poll");
        receiver.usePep(pep);
        try {
            receiver.start();
            assertTrue(receiver.isRunning());
            fail.set(true);
            java.util.concurrent.atomic.AtomicReference<Throwable> first = new java.util.concurrent.atomic.AtomicReference<>();
            java.util.concurrent.atomic.AtomicReference<Throwable> second = new java.util.concurrent.atomic.AtomicReference<>();
            Thread owner = caller(receiver, first, "owner");
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS), "the poll is in flight");
            Thread waiter = caller(receiver, second, "waiter");
            await(() -> waiter.getState() == Thread.State.WAITING, "the second caller waits on the poll in flight");
            release.countDown();
            owner.join(10_000);
            waiter.join(10_000);
            assertFalse(owner.isAlive() || waiter.isAlive(), "no caller hangs");
            assertSame(injected, first.get(), "the caller gets the error itself");
            assertSame(injected, second.get(), "the waiter gets the error itself");
            assertFalse(receiver.isRunning(), "the receiver is stopped");
            assertEquals(com.iyasec.pep.EventStream.DOWN, pep.status().eventStream);
        } finally {
            release.countDown();
            receiver.stop();
            pep.close();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aVirtualMachineErrorFromAHandlerStopsTheReceiver() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        SignalsReceiver receiver = receiver();
        StackOverflowError injected = new StackOverflowError("injected");
        receiver.on(Events.ASSURANCE_LEVEL_CHANGE, event -> { throw injected; });
        com.iyasec.pep.Pep pep = pep(tempDir, "pep-vm-handler");
        receiver.usePep(pep);
        try {
            receiver.start();
            String jti = deliver(Events.ASSURANCE_LEVEL_CHANGE, Map.of("format", "email", "email", "nobody@example.com"), null, pair);
            assertSame(injected, assertThrows(StackOverflowError.class, receiver::pollOnce));
            assertFalse(receiver.isRunning());
            assertEquals(com.iyasec.pep.EventStream.DOWN, pep.status().eventStream);
            assertTrue(queue.containsKey(jti), "the SET is delivered again");
        } finally {
            receiver.stop();
            pep.close();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void acknowledgementsGoWithTheNextPollWhenAPollIsNotDelivered() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicInteger polls = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean fail = new java.util.concurrent.atomic.AtomicBoolean();
        SignalsReceiver receiver = injecting(60_000L, polls, () -> fail.getAndSet(false) ? new AssertionError("injected") : null);
        try {
            receiver.start();
            String jti = deliver(Events.CREDENTIAL_CHANGE, Map.of("format", "email", "email", "nobody@example.com"), null, pair);
            receiver.pollOnce();
            assertFalse(acked.contains(jti));
            fail.set(true);
            assertThrows(GnapError.class, receiver::pollOnce);
            assertFalse(acked.contains(jti), "the failed poll sent nothing");
            receiver.pollOnce();
            assertTrue(acked.contains(jti), "the acknowledgement went with the next poll");
        } finally {
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aHandlerThatThrowsAnErrorIsLoggedAndTheSetAcknowledged() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        java.util.concurrent.atomic.AtomicBoolean vm = new java.util.concurrent.atomic.AtomicBoolean();
        List<String> after = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = receiver();
        receiver.on(Events.TOKEN_CLAIMS_CHANGE, event -> {
            if (vm.get()) throw new StackOverflowError("injected");
            throw new AssertionError("injected");
        });
        receiver.on(Events.TOKEN_CLAIMS_CHANGE, event -> after.add(event.jti));
        try {
            receiver.start();
            String jti = deliver(Events.TOKEN_CLAIMS_CHANGE, Map.of("format", "email", "email", "nobody@example.com"), null, pair);
            receiver.pollOnce();
            assertTrue(after.contains(jti), "the next handler is still called");
            receiver.pollOnce();
            assertTrue(acked.contains(jti), "the SET is acknowledged");
            vm.set(true);
            String again = deliver(Events.TOKEN_CLAIMS_CHANGE, Map.of("format", "email", "email", "nobody@example.com"), null, pair);
            assertThrows(StackOverflowError.class, receiver::pollOnce);
            vm.set(false);
            assertTrue(queue.containsKey(again), "the SET is delivered again");
            receiver.pollOnce();
            receiver.pollOnce();
            assertTrue(acked.contains(again));
        } finally {
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    @Test
    void aDeeplyNestedTransmitterAnswerIsRefused() throws Exception {
        List<Map<String, Object>> savedStreams = new ArrayList<>(streams);
        int savedCreated = created;
        Saved saved = new Saved();
        SignalsReceiver receiver = receiver();
        try {
            receiver.start();
            pollAnswer = "{\"sets\":" + "[".repeat(50_000);
            assertFalse(receiver.pollOnce(), "the answer is not read as JSON");
            pollAnswer = null;
            assertFalse(receiver.pollOnce());
        } finally {
            pollAnswer = null;
            receiver.stop();
            restoreTransmitter(savedStreams, savedCreated);
            saved.restore();
        }
    }

    private static SignalsReceiver receiver() {
        return new SignalsReceiver(base, (ids, event) -> { }, null, request -> Map.of("authorization", "GNAP app-token"), 60_000L);
    }

    private static void restoreTransmitter(List<Map<String, Object>> savedStreams, int savedCreated) {
        streams.clear();
        streams.addAll(savedStreams);
        created = savedCreated;
        subjectEndpoints = false;
        subjectStatus = 204;
        subjectCalls.clear();
    }

    private static void send(com.sun.net.httpserver.HttpExchange exchange, int status, String body) {
        try {
            byte[] raw = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, raw.length);
            exchange.getResponseBody().write(raw);
            exchange.close();
        } catch (java.io.IOException err) {
            throw new java.io.UncheckedIOException(err);
        }
    }

    private static String deliver(String type, Map<String, Object> subId, Map<String, Object> extra, KeyPair key) throws Exception {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("event_timestamp", 1);
        if (extra != null) event.putAll(extra);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", base);
        payload.put("aud", "my-app");
        payload.put("jti", jti);
        payload.put("iat", 1);
        payload.put("sub_id", subId);
        payload.put("events", Map.of(type, event));
        queue.put(jti, jws(payload, key, null));
        return jti;
    }

    private static String jws(Map<String, Object> payload, KeyPair key, Map<String, Object> header) throws Exception {
        Map<String, Object> head = header == null ? new LinkedHashMap<>(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")) : new LinkedHashMap<>(header);
        String h = Json.b64url(Json.dumps(head).getBytes(StandardCharsets.UTF_8));
        String p = Json.b64url(Json.dumps(payload).getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key.getPrivate());
        signature.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + Json.b64url(signature.sign());
    }

    private static byte[] unsigned(java.math.BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return raw;
    }
}
