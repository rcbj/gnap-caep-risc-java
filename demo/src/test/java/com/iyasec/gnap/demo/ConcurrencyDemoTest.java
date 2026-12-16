// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.demo;

import com.iyasec.gnap.Hashes;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.Subject;
import com.iyasec.gnap.X509Gen;
import com.iyasec.gnap.ssf.Events;
import com.iyasec.gnap.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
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
 * The demo, started in process against a stub authorization server and
 * transmitter, used by several people at once, each with their own cookies.
 */
class ConcurrencyDemoTest {
    static final int USERS = 10;
    static final long CONTINUE_DELAY_MS = 400;
    static HttpServer as;
    static String asBase;
    static HttpServer demo;
    static String demoBase;
    static ExecutorService pool;
    static final AtomicInteger grants = new AtomicInteger();
    static final Map<Integer, String> nonces = new ConcurrentHashMap<>();
    /** The grant number each person's sign-in got. */
    static final Map<String, Integer> grantOf = new ConcurrentHashMap<>();
    static final List<String> ssfAuthorizations = Collections.synchronizedList(new ArrayList<>());
    /** The continuation URI paths the demo revoked (DELETE). */
    static final List<String> revoked = Collections.synchronizedList(new ArrayList<>());
    /** The people the transmitter holds as stream subjects. Guarded by itself. */
    static final java.util.Set<String> subjects = new java.util.HashSet<>();

    @BeforeAll
    static void up() throws Exception {
        pool = Executors.newCachedThreadPool();
        as = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        as.createContext("/", ConcurrencyDemoTest::handle);
        as.setExecutor(Executors.newCachedThreadPool());
        as.start();
        asBase = "http://127.0.0.1:" + as.getAddress().getPort();
        X509Gen.KeyPairPem key = X509Gen.createSelfSigned("gnap-demo-concurrency");
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("grantEndpoint", asBase + "/gnap");
        config.put("application", "concurrency-demo");
        config.put("allowInsecure", true);
        config.put("access", List.of("ssf.read", "ssf.manage"));
        config.put("keyProof", "httpsig");
        config.put("privateKey", key.privateKeyPem);
        config.put("certificate", key.certificatePem);
        config.put("finishUri", "http://127.0.0.1:3000/callback");
        config.put("useInstanceId", false);
        config.put("ssf", Map.of("transmitter", asBase, "pollIntervalMs", 200));
        Path dir = Files.createTempDirectory("gnap-demo-concurrency");
        Path file = dir.resolve("gnap.json");
        Files.writeString(file, Json.dumps(config));
        demo = Demo.serve(new InetSocketAddress("127.0.0.1", 0), "", false, file);
        demoBase = "http://127.0.0.1:" + demo.getAddress().getPort();
    }

    @AfterAll
    static void down() {
        if (demo != null) demo.stop(0);
        if (as != null) as.stop(0);
        if (pool != null) pool.shutdownNow();
    }

    /**
     * Several people sign in at once, each in their own browser. Every one
     * ends signed in as themselves; the requests are served in parallel (the
     * authorization server answers each continuation slowly, so a demo that
     * served one request at a time would take USERS times as long); one
     * person's sign-out leaves the others signed in; and the Shared Signals
     * receiver authenticates with the client's own grant, never a person's.
     */
    @Test
    void concurrencySeveralBrowsersEachSeeOnlyTheirOwnSession() throws Exception {
        List<Browser> browsers = new ArrayList<>();
        for (int u = 0; u < USERS; u++) browsers.add(new Browser());
        CyclicBarrier barrier = new CyclicBarrier(USERS);
        List<Future<String>> signIns = new ArrayList<>();
        long started = System.nanoTime();
        for (int u = 0; u < USERS; u++) {
            Browser browser = browsers.get(u);
            String person = "person" + u;
            signIns.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return signIn(browser, person);
            }));
        }
        for (int u = 0; u < USERS; u++) assertEquals("person" + u, signIns.get(u).get(30, TimeUnit.SECONDS));
        long wallMs = (System.nanoTime() - started) / 1_000_000;
        assertTrue(wallMs < CONTINUE_DELAY_MS * USERS / 2, "the sign-ins took " + wallMs + " ms: the demo is not serving requests in parallel");

        for (int u = 0; u < USERS; u++) assertEquals("person" + u, subject(browsers.get(u)), "a browser saw somebody else's session");

        HttpResponse<String> out = browsers.get(0).send(HttpRequest.newBuilder(URI.create(demoBase + "/logout")).POST(HttpRequest.BodyPublishers.noBody()));
        assertEquals(303, out.statusCode());
        assertEquals(null, subject(browsers.get(0)));
        for (int u = 1; u < USERS; u++) assertEquals("person" + u, subject(browsers.get(u)), "one sign-out ended another person's session");

        assertFalse(ssfAuthorizations.isEmpty(), "the Shared Signals receiver must have started");
        for (String auth : ssfAuthorizations) {
            assertEquals("GNAP client-token", auth, "the receiver authenticated with something other than its own client grant");
        }
    }

    /**
     * Finding: a session-revoked event cleared EVERY session. It now ends
     * only the sessions of the person or email the event names.
     */
    @Test
    void concurrencySessionRevokedEndsOnlyThatPersonsSessions() {
        Subject.Person ada = person("urn:uuid:ada", "ada@example.com");
        Subject.Person bob = person("urn:uuid:bob", "bob@example.com");
        Demo.SESSIONS.put("ada-1", new Demo.Session(ada, null, null));
        Demo.SESSIONS.put("ada-2", new Demo.Session(ada, null, null));
        Demo.SESSIONS.put("bob-1", new Demo.Session(bob, null, null));
        Demo.rememberEvent(new SignalsReceiver.Event(Events.SESSION_REVOKED, Map.of(), Map.of("person", "urn:uuid:ada"), "jti-1", List.of(), false));
        assertFalse(Demo.SESSIONS.containsKey("ada-1"));
        assertFalse(Demo.SESSIONS.containsKey("ada-2"));
        assertTrue(Demo.SESSIONS.containsKey("bob-1"), "an event about Ada signed Bob out");
        Demo.rememberEvent(new SignalsReceiver.Event(Events.SESSION_REVOKED, Map.of(), Map.of("email", "BOB@example.com"), "jti-2", List.of(), false));
        assertFalse(Demo.SESSIONS.containsKey("bob-1"));
        Demo.SESSIONS.put("bob-2", new Demo.Session(bob, null, null));
        Demo.rememberEvent(new SignalsReceiver.Event(Events.SESSION_REVOKED, Map.of(), Map.of("idp_session", "unknown"), "jti-3", List.of(), false));
        assertTrue(Demo.SESSIONS.containsKey("bob-2"), "an event naming nobody signed somebody out");
        Demo.SESSIONS.remove("bob-2");
    }

    /**
     * A brand-new browser (no session cookie) starts two sign-ins, one after the other,
     * and both finish at the same moment. The browser keeps ONE session; the
     * other is never placed and its grant is revoked, so nothing is orphaned:
     * no session nobody holds, no subject tracked for it, no grant left live.
     */
    @Test
    void concurrencyTwoFinishesInANewBrowserKeepOneSession() throws Exception {
        for (int round = 0; round < 5; round++) {
            String first = "twinA" + round;
            String second = "twinB" + round;
            Browser browser = new Browser();
            String callbackA = approve(browser, first);
            Browser inFlightA = browser.snapshot();
            String callbackB = approve(browser, second);
            CyclicBarrier barrier = new CyclicBarrier(2);
            Future<HttpResponse<String>> a = pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return inFlightA.send(HttpRequest.newBuilder(URI.create(callbackA)));
            });
            Future<HttpResponse<String>> b = pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return browser.send(HttpRequest.newBuilder(URI.create(callbackB)));
            });
            HttpResponse<String> ra = a.get(30, TimeUnit.SECONDS);
            HttpResponse<String> rb = b.get(30, TimeUnit.SECONDS);
            assertEquals(303, ra.statusCode(), ra.body());
            assertEquals(303, rb.statusCode(), rb.body());
            boolean aPlaced = setsSession(ra);
            boolean bPlaced = setsSession(rb);
            assertTrue(aPlaced ^ bPlaced, "round " + round + ": exactly one of the two finishes may give the browser a session");
            String winner = aPlaced ? first : second;
            String loser = aPlaced ? second : first;
            assertEquals(1, sessionsOf(winner), "round " + round);
            assertEquals(0, sessionsOf(loser), "round " + round + ": the other finish left a session nobody holds");
            assertTrue(revoked.contains("/grant/" + grantOf.get(loser)), "round " + round + ": the discarded sign-in's grant was not revoked");
            assertFalse(revoked.contains("/grant/" + grantOf.get(winner)), "round " + round + ": the kept sign-in's grant was revoked");
            awaitSubject(winner);
            synchronized (subjects) {
                assertFalse(subjects.contains(loser), "round " + round + ": the discarded sign-in is tracked");
            }
            Browser holder = aPlaced ? inFlightA : browser;
            assertEquals(winner, subject(holder));
        }
    }

    /** Signing in again in a browser that has a session ends that session: one browser, one session. */
    @Test
    void concurrencySigningInAgainEndsTheOldSession() throws Exception {
        Browser browser = new Browser();
        assertEquals("again1", signIn(browser, "again1"));
        assertEquals("again2", signIn(browser, "again2"));
        assertEquals(0, sessionsOf("again1"), "the browser's earlier session was left behind");
        assertEquals(1, sessionsOf("again2"));
        assertTrue(revoked.contains("/grant/" + grantOf.get("again1")), "the earlier session's grant was not revoked");
    }

    private static boolean setsSession(HttpResponse<String> response) {
        for (String set : response.headers().allValues("Set-Cookie")) if (set.startsWith(Demo.SESSION_COOKIE + "=") && !set.startsWith(Demo.SESSION_COOKIE + "=;")) return true;
        return false;
    }

    private static long sessionsOf(String person) {
        return Demo.SESSIONS.values().stream().filter(one -> one.person() != null && person.equals(one.person().sub)).count();
    }

    private static void awaitSubject(String person) throws InterruptedException {
        // The kept session is tracked just after its response is written.
        for (int i = 0; i < 100; i++) {
            synchronized (subjects) {
                if (subjects.contains(person)) return;
            }
            Thread.sleep(50);
        }
        throw new AssertionError(person + " was never added as a stream subject");
    }

    /** Starts a sign-in in this browser and has the person approve it; returns the callback URL, not yet followed. */
    private static String approve(Browser browser, String person) throws Exception {
        HttpResponse<String> login = browser.send(HttpRequest.newBuilder(URI.create(demoBase + "/login")));
        assertEquals(302, login.statusCode(), login.body());
        String approve = login.headers().firstValue("Location").orElseThrow()
                + "?user=" + URLEncoder.encode(person, StandardCharsets.UTF_8)
                + "&finish=" + URLEncoder.encode(demoBase + "/callback", StandardCharsets.UTF_8);
        HttpResponse<String> back = browser.send(HttpRequest.newBuilder(URI.create(approve)));
        assertEquals(302, back.statusCode());
        return back.headers().firstValue("Location").orElseThrow();
    }

    private static Subject.Person person(String sub, String email) {
        return new Subject.Person(sub, Map.of(), false, asBase, null, email, null, null, null);
    }

    /** Signs one person in through the demo in their own browser; returns the subject /live-status shows. */
    private static String signIn(Browser browser, String person) throws Exception {
        HttpResponse<String> login = browser.send(HttpRequest.newBuilder(URI.create(demoBase + "/login")));
        assertEquals(302, login.statusCode(), login.body());
        String approve = login.headers().firstValue("Location").orElseThrow()
                + "?user=" + URLEncoder.encode(person, StandardCharsets.UTF_8)
                + "&finish=" + URLEncoder.encode(demoBase + "/callback", StandardCharsets.UTF_8);
        HttpResponse<String> back = browser.send(HttpRequest.newBuilder(URI.create(approve)));
        assertEquals(302, back.statusCode());
        HttpResponse<String> callback = browser.send(HttpRequest.newBuilder(URI.create(back.headers().firstValue("Location").orElseThrow())));
        assertEquals(303, callback.statusCode(), callback.body());
        return subject(browser);
    }

    private static String subject(Browser browser) throws Exception {
        HttpResponse<String> status = browser.send(HttpRequest.newBuilder(URI.create(demoBase + "/live-status")));
        Map<String, Object> doc = Json.map(Json.parse(status.body()));
        return Boolean.TRUE.equals(doc.get("signedIn")) ? String.valueOf(doc.get("subject")) : null;
    }

    /**
     * One person's browser: its own cookie jar, no redirects followed. The JDK's
     * CookieManager drops a cookie whose Path is not a prefix of the request
     * path (the pending cookie is set on /login for /callback), so the jar is kept here.
     */
    static final class Browser {
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        private final Map<String, String> jar = new LinkedHashMap<>();

        /** The same browser's cookies at this moment: a request already in flight carries these. */
        Browser snapshot() {
            Browser copy = new Browser();
            copy.jar.putAll(jar);
            return copy;
        }

        String cookie(String name) {
            return jar.get(name);
        }

        HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
            if (request.build().uri().toString().startsWith(demoBase) && !jar.isEmpty()) {
                StringBuilder header = new StringBuilder();
                for (Map.Entry<String, String> cookie : jar.entrySet()) {
                    if (header.length() > 0) header.append("; ");
                    header.append(cookie.getKey()).append('=').append(cookie.getValue());
                }
                request.header("Cookie", header.toString());
            }
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            for (String set : response.headers().allValues("Set-Cookie")) {
                String pair = set.split(";", 2)[0];
                int eq = pair.indexOf('=');
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                if (value.isEmpty() || set.contains("Max-Age=0")) jar.remove(name);
                else jar.put(name, value);
            }
            return response;
        }
    }

    private static void handle(HttpExchange exchange) {
        try {
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if (path.startsWith("/ssf") || path.startsWith("/.well-known/ssf")) {
                String auth = exchange.getRequestHeaders().getFirst("Authorization");
                ssfAuthorizations.add(auth == null ? "" : auth);
            }
            if ("OPTIONS".equals(method) && "/gnap".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of("grant_request_endpoint", asBase + "/gnap", "key_proofs_supported", List.of("httpsig"))));
                return;
            }
            if ("POST".equals(method) && "/gnap".equals(path)) {
                Map<String, Object> interact = Json.map(Json.map(Json.parse(text)).get("interact"));
                if (interact == null) {
                    send(exchange, 200, Json.dumps(Map.of("access_token", Map.of("value", "client-token", "access", List.of("ssf.read", "ssf.manage"), "expires_in", 3600))));
                    return;
                }
                int n = grants.incrementAndGet();
                nonces.put(n, String.valueOf(Json.map(interact.get("finish")).get("nonce")));
                send(exchange, 200, Json.dumps(Map.of(
                        "interact", Map.of("redirect", asBase + "/interact/" + n, "finish", "server-" + n),
                        "continue", Map.of("uri", asBase + "/continue/" + n, "wait", 0, "access_token", Map.of("value", "cont-" + n)))));
                return;
            }
            if ("GET".equals(method) && path.startsWith("/interact/")) {
                int n = Integer.parseInt(path.substring("/interact/".length()));
                Map<String, String> query = new LinkedHashMap<>();
                for (String part : exchange.getRequestURI().getRawQuery().split("&")) {
                    int eq = part.indexOf('=');
                    query.put(part.substring(0, eq), URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8));
                }
                String ref = "ref-" + query.get("user") + "-" + n;
                String hash = Hashes.interactionHash(nonces.get(n), "server-" + n, ref, asBase + "/gnap");
                exchange.getResponseHeaders().add("Location", query.get("finish") + "?hash=" + URLEncoder.encode(hash, StandardCharsets.UTF_8) + "&interact_ref=" + ref);
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            if ("POST".equals(method) && path.startsWith("/continue/")) {
                int n = Integer.parseInt(path.substring("/continue/".length()));
                Thread.sleep(CONTINUE_DELAY_MS);
                String ref = String.valueOf(Json.map(Json.parse(text)).get("interact_ref"));
                String person = ref.substring(4, ref.lastIndexOf('-'));
                grantOf.put(person, n);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("access_token", Map.of("value", "access-" + person, "access", List.of("ssf.read"), "expires_in", 3600));
                body.put("continue", Map.of("uri", asBase + "/grant/" + n, "access_token", Map.of("value", "cont-next-" + n)));
                body.put("subject", Map.of("sub_ids", List.of(Map.of("format", "iss_sub", "iss", asBase, "sub", person))));
                send(exchange, 200, Json.dumps(body));
                return;
            }
            if ("DELETE".equals(method)) {
                revoked.add(path);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("/.well-known/ssf-configuration".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of("issuer", asBase, "jwks_uri", asBase + "/jwks", "configuration_endpoint", asBase + "/ssf/stream",
                        "delivery_methods_supported", List.of("urn:ietf:rfc:8936"),
                        "add_subject_endpoint", asBase + "/ssf/subjects/add", "remove_subject_endpoint", asBase + "/ssf/subjects/remove")));
                return;
            }
            if (path.startsWith("/ssf/subjects/")) {
                Object sub = Json.map(Json.map(Json.parse(text)).get("subject")).get("sub");
                synchronized (subjects) {
                    if (path.endsWith("/add")) subjects.add(String.valueOf(sub));
                    else subjects.remove(String.valueOf(sub));
                }
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("/jwks".equals(path)) {
                send(exchange, 200, Json.dumps(Map.of("keys", List.of())));
                return;
            }
            if ("/ssf/stream".equals(path) && "GET".equals(method)) {
                send(exchange, 404, "{}");
                return;
            }
            if ("/ssf/stream".equals(path) && "POST".equals(method)) {
                send(exchange, 201, Json.dumps(Map.of("stream_id", "s1", "iss", asBase, "aud", "concurrency-demo",
                        "delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", asBase + "/ssf/poll/s1"))));
                return;
            }
            if (path.startsWith("/ssf/poll/")) {
                send(exchange, 200, Json.dumps(Map.of("sets", Map.of(), "moreAvailable", false)));
                return;
            }
            send(exchange, 404, "{}");
        } catch (Exception err) {
            try {
                send(exchange, 500, Json.dumps(Map.of("error", String.valueOf(err))));
            } catch (Exception ignored) {
                exchange.close();
            }
        }
    }

    private static void send(HttpExchange exchange, int status, String body) throws Exception {
        byte[] raw = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, raw.length);
        exchange.getResponseBody().write(raw);
        exchange.close();
    }
}
