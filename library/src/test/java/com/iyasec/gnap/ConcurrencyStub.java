// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A thread-safe stub of a GNAP authorization server, its OpenID issuer and a
 * Shared Signals transmitter, on one plain-HTTP loopback listener served by a
 * thread pool. The concurrency tests share it. It counts the calls it gets, so
 * a test can tell how many times a one-time step really happened.
 *
 * <p>A grant asked for with an interaction gets number n: the redirect is
 * {@code /interact/n} and the continuation {@code /continue/n}. The
 * interact_ref names the person: {@code ref-<person>-<anything>}. A grant asked
 * for without an interaction is a client grant, token {@code client-token}.
 */
final class ConcurrencyStub implements AutoCloseable {
    final HttpServer server;
    final String base;
    final KeyPair setKey;
    final Map<String, Object> setJwk;
    final X509Gen.KeyPairPem clientPem = X509Gen.createSelfSigned("gnap-concurrency-client");
    /** Calls per "METHOD path"-prefix key; see {@link #count}. */
    private final Map<String, AtomicInteger> calls = new ConcurrentHashMap<>();
    private final AtomicInteger grants = new AtomicInteger();
    private final Map<Integer, String> clientNonces = new ConcurrentHashMap<>();
    /** Continue calls per grant number. */
    final Map<Integer, AtomicInteger> continues = new ConcurrentHashMap<>();
    /** The Authorization header of every Shared Signals call, in order. */
    final List<String> ssfAuthorizations = Collections.synchronizedList(new ArrayList<>());
    /** The subjects the transmitter holds for the stream, by JSON. Guarded by itself. */
    final Set<String> subjects = new LinkedHashSet<>();
    /** Queued SETs by jti. Guarded by itself. */
    final Map<String, String> queue = new LinkedHashMap<>();
    private final List<Map<String, Object>> streams = Collections.synchronizedList(new ArrayList<>());
    volatile long continueDelayMs;
    volatile long jwksDelayMs;
    volatile long removeSubjectDelayMs;
    volatile boolean idTokens;
    volatile boolean subjectEndpoints = true;
    /** Issue access tokens with a manage URI {@code /manage/n}, and answer rotations there. */
    volatile boolean manageTokens;
    volatile long rotateDelayMs;
    /** Rotations per grant number. */
    final Map<Integer, AtomicInteger> rotations = new ConcurrentHashMap<>();

    ConcurrencyStub() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        setKey = generator.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) setKey.getPublic();
        setJwk = new LinkedHashMap<>();
        setJwk.put("kty", "RSA");
        setJwk.put("n", Json.b64url(unsigned(pub.getModulus())));
        setJwk.put("e", Json.b64url(unsigned(pub.getPublicExponent())));
        setJwk.put("kid", "k1");
        setJwk.put("alg", "RS256");
        setJwk.put("use", "sig");
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    int count(String key) {
        AtomicInteger found = calls.get(key);
        return found == null ? 0 : found.get();
    }

    void resetCounts() {
        calls.clear();
        ssfAuthorizations.clear();
    }

    /** A GNAP client of this stub: plain HTTP, signals off unless a transmitter is given. */
    GnapClient client(String transmitter) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grantEndpoint", base + "/gnap");
        body.put("application", "concurrency-demo");
        body.put("allowInsecure", true);
        body.put("access", List.of("orders.read"));
        body.put("subIdFormats", List.of("iss_sub", "account", "opaque"));
        body.put("assertionFormats", List.of("id_token"));
        body.put("keyProof", "httpsig");
        body.put("privateKey", clientPem.privateKeyPem);
        body.put("certificate", clientPem.certificatePem);
        body.put("finishUri", "http://127.0.0.1:9/callback");
        body.put("useInstanceId", false);
        if (transmitter == null) body.put("signals", false);
        else body.put("ssf", Map.of("transmitter", transmitter));
        return GnapClient.create(GnapClient.resolve(body, Path.of(".")));
    }

    /** The client nonce grant n was asked for with. */
    String clientNonce(int grant) {
        return clientNonces.get(grant);
    }

    /** The finish hash the authorization server would send for grant n and this interact_ref. */
    String finishHash(int grant, String interactRef) {
        return Hashes.interactionHash(clientNonces.get(grant), "server-nonce-" + grant, interactRef, base + "/gnap");
    }

    /** The grant number of a redirect URL this stub returned. */
    static int grantOf(String redirect) {
        return Integer.parseInt(redirect.substring(redirect.lastIndexOf('/') + 1));
    }

    String signSet(Map<String, Object> payload) throws Exception {
        String h = Json.b64url(Json.dumps(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")).getBytes(StandardCharsets.UTF_8));
        String p = Json.b64url(Json.dumps(payload).getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(setKey.getPrivate());
        signature.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + Json.b64url(signature.sign());
    }

    /** Queues a SET of one event type about the subject given. */
    void queueEvent(String jti, String type, Map<String, Object> subId) throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", base);
        payload.put("aud", "concurrency-demo");
        payload.put("jti", jti);
        payload.put("iat", System.currentTimeMillis() / 1000);
        payload.put("sub_id", subId);
        payload.put("events", Map.of(type, Map.of()));
        String set = signSet(payload);
        synchronized (queue) {
            queue.put(jti, set);
        }
    }

    /** Queues a session-revoked SET naming one person by iss_sub. */
    void queueSessionRevoked(String jti, String person) throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", base);
        payload.put("aud", "concurrency-demo");
        payload.put("jti", jti);
        payload.put("iat", System.currentTimeMillis() / 1000);
        payload.put("sub_id", Map.of("format", "iss_sub", "iss", base, "sub", person));
        payload.put("events", Map.of("https://schemas.openid.net/secevent/caep/event-type/session-revoked", Map.of()));
        String set = signSet(payload);
        synchronized (queue) {
            queue.put(jti, set);
        }
    }

    boolean holdsSubject(String person) {
        synchronized (subjects) {
            for (String one : subjects) if (one.contains("\"" + person + "\"")) return true;
            return false;
        }
    }

    private void bump(String key) {
        calls.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
    }

    private void handle(HttpExchange exchange) {
        try {
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            bump(method + " " + path);
            if (path.startsWith("/ssf") || path.equals("/.well-known/ssf-configuration")) {
                String auth = exchange.getRequestHeaders().getFirst("Authorization");
                ssfAuthorizations.add(auth == null ? "" : auth);
            }
            if ("OPTIONS".equals(method) && "/gnap".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of(
                        "grant_request_endpoint", base + "/gnap",
                        "key_proofs_supported", List.of("httpsig", "jwsd", "mtls"),
                        "interaction_finish_methods_supported", List.of("redirect", "push"),
                        "sub_id_formats_supported", List.of("iss_sub", "opaque"),
                        "assertion_formats_supported", List.of("id_token"))));
                return;
            }
            if ("POST".equals(method) && "/gnap".equals(path)) {
                Map<String, Object> body = Json.map(Json.parse(text));
                Map<String, Object> interact = Json.map(body.get("interact"));
                if (interact == null) {
                    Map<String, Object> token = new LinkedHashMap<>();
                    token.put("value", "client-token");
                    token.put("access", Json.map(body.get("access_token")).get("access"));
                    token.put("expires_in", 3600);
                    send(exchange, 200, Json.dumps(Map.of("access_token", token)));
                    return;
                }
                int n = grants.incrementAndGet();
                clientNonces.put(n, String.valueOf(Json.map(interact.get("finish")).get("nonce")));
                send(exchange, 200, Json.dumps(Map.of(
                        "interact", Map.of("redirect", base + "/interact/" + n, "finish", "server-nonce-" + n),
                        "continue", Map.of("uri", base + "/continue/" + n, "wait", 0, "access_token", Map.of("value", "cont-" + n)))));
                return;
            }
            if ("GET".equals(method) && path.startsWith("/interact/")) {
                // The person's approval page: ?user=<person>&finish=<finish URI> sends the browser back.
                int n = Integer.parseInt(path.substring("/interact/".length()));
                Map<String, String> query = query(exchange.getRequestURI().getRawQuery());
                String ref = "ref-" + query.get("user") + "-" + n;
                String location = query.get("finish") + "?hash=" + URLEncoder.encode(finishHash(n, ref), StandardCharsets.UTF_8)
                        + "&interact_ref=" + URLEncoder.encode(ref, StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Location", location);
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            if ("POST".equals(method) && path.startsWith("/continue/")) {
                int n = Integer.parseInt(path.substring("/continue/".length()));
                continues.computeIfAbsent(n, k -> new AtomicInteger()).incrementAndGet();
                if (continueDelayMs > 0) Thread.sleep(continueDelayMs);
                String ref = String.valueOf(Json.map(Json.parse(text)).get("interact_ref"));
                String person = ref.substring(4, ref.lastIndexOf('-'));
                Map<String, Object> token = new LinkedHashMap<>();
                token.put("value", "access-" + person + "-" + n);
                token.put("access", List.of("orders.read"));
                token.put("expires_in", 3600);
                if (manageTokens) token.put("manage", Map.of("uri", base + "/manage/" + n, "access_token", Map.of("value", "manage-" + n + "-0")));
                Map<String, Object> subject = new LinkedHashMap<>();
                subject.put("sub_ids", List.of(Map.of("format", "iss_sub", "iss", base, "sub", person)));
                if (idTokens) subject.put("assertions", List.of(Map.of("format", "id_token", "value", idToken(person))));
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("access_token", token);
                body.put("continue", Map.of("uri", base + "/grant/" + n, "access_token", Map.of("value", "cont-next-" + n)));
                body.put("subject", subject);
                send(exchange, 200, Json.dumps(body));
                return;
            }
            if ("POST".equals(method) && path.startsWith("/manage/")) {
                int n = Integer.parseInt(path.substring("/manage/".length()));
                int count = rotations.computeIfAbsent(n, k -> new AtomicInteger()).incrementAndGet();
                if (rotateDelayMs > 0) Thread.sleep(rotateDelayMs);
                Map<String, Object> token = new LinkedHashMap<>();
                token.put("value", "rotated-" + n + "-" + count);
                token.put("access", List.of("orders.read"));
                token.put("expires_in", 3600);
                token.put("manage", Map.of("uri", base + "/manage/" + n, "access_token", Map.of("value", "manage-" + n + "-" + count)));
                send(exchange, 200, Json.dumps(Map.of("access_token", token)));
                return;
            }
            if ("DELETE".equals(method)) {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("/.well-known/openid-configuration".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of("issuer", base, "jwks_uri", base + "/jwks")));
                return;
            }
            if ("/jwks".equals(path)) {
                if (jwksDelayMs > 0) Thread.sleep(jwksDelayMs);
                send(exchange, 200, Json.dumps(Map.of("keys", List.of(setJwk))));
                return;
            }
            if ("/.well-known/ssf-configuration".equals(path)) {
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("issuer", base);
                doc.put("jwks_uri", base + "/jwks");
                doc.put("configuration_endpoint", base + "/ssf/stream");
                doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
                if (subjectEndpoints) {
                    doc.put("add_subject_endpoint", base + "/ssf/subjects/add");
                    doc.put("remove_subject_endpoint", base + "/ssf/subjects/remove");
                }
                send(exchange, 200, Json.dumps(doc));
                return;
            }
            if ("/ssf/stream".equals(path) && "GET".equals(method)) {
                send(exchange, 404, "{}");
                return;
            }
            if ("/ssf/stream".equals(path) && "POST".equals(method)) {
                Map<String, Object> body = Json.map(Json.parse(text));
                int id;
                synchronized (streams) {
                    id = streams.size() + 1;
                    Map<String, Object> stream = new LinkedHashMap<>();
                    stream.put("stream_id", "s" + id);
                    stream.put("iss", base);
                    stream.put("aud", "concurrency-demo");
                    stream.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", base + "/ssf/poll/s" + id));
                    stream.put("events_requested", body.get("events_requested"));
                    stream.put("events_delivered", body.get("events_requested"));
                    streams.add(stream);
                    send(exchange, 201, Json.dumps(stream));
                }
                return;
            }
            if ("/ssf/subjects/add".equals(path)) {
                String subject = Json.dumps(Json.map(Json.parse(text)).get("subject"));
                synchronized (subjects) {
                    subjects.add(subject);
                }
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("/ssf/subjects/remove".equals(path)) {
                String subject = Json.dumps(Json.map(Json.parse(text)).get("subject"));
                // The removal takes effect after the delay, as a slow transmitter's would.
                if (removeSubjectDelayMs > 0) Thread.sleep(removeSubjectDelayMs);
                synchronized (subjects) {
                    subjects.remove(subject);
                }
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if (path.startsWith("/ssf/poll/")) {
                Map<String, Object> body = Json.map(Json.parse(text.isBlank() ? "{}" : text));
                Map<String, String> sets;
                synchronized (queue) {
                    if (body.get("ack") instanceof List<?> list) for (Object jti : list) queue.remove(String.valueOf(jti));
                    if (body.get("setErrs") instanceof Map<?, ?> errs) for (Object jti : errs.keySet()) queue.remove(String.valueOf(jti));
                    sets = new LinkedHashMap<>(queue);
                }
                send(exchange, 200, Json.dumps(Map.of("sets", sets, "moreAvailable", false)));
                return;
            }
            send(exchange, 404, Json.dumps(Map.of("error", "not_found")));
        } catch (Exception err) {
            try {
                send(exchange, 500, Json.dumps(Map.of("error", String.valueOf(err))));
            } catch (Exception ignored) {
                exchange.close();
            }
        }
    }

    private String idToken(String person) throws Exception {
        String header = Json.b64url(Json.dumps(Map.of("alg", "RS256", "kid", "k1", "typ", "JWT")).getBytes(StandardCharsets.UTF_8));
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", base);
        claims.put("aud", "concurrency-demo");
        claims.put("sub", person);
        claims.put("exp", now + 600);
        claims.put("iat", now);
        claims.put("email", person + "@example.com");
        String payload = Json.b64url(Json.dumps(claims).getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(setKey.getPrivate());
        signature.update((header + "." + payload).getBytes(StandardCharsets.US_ASCII));
        return header + "." + payload + "." + Json.b64url(signature.sign());
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new LinkedHashMap<>();
        if (raw == null) return out;
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            if (eq < 0) continue;
            out.put(java.net.URLDecoder.decode(part.substring(0, eq), StandardCharsets.UTF_8),
                    java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return out;
    }

    private static void send(HttpExchange exchange, int status, String body) throws Exception {
        byte[] raw = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, raw.length);
        exchange.getResponseBody().write(raw);
        exchange.close();
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return raw;
    }
}
