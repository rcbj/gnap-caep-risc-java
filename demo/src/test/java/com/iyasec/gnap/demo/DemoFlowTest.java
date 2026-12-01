// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.demo;

import com.iyasec.gnap.Hashes;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.X509Gen;
import com.iyasec.gnap.ssf.Events;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigInteger;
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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The demo in process, against a stub authorization server and a stub PDP.
 * Signed-out pages are 401. A verification event is one log row. The orders
 * policy then moves the PEP from 0 to 3 decisions (2 allowed, 1 refused),
 * and the other user is refused only the attribute page.
 */
class DemoFlowTest {
    private static final String ALLOWED = "gnap-demo-user";
    private static final String DENIED = "gnap-demo-denied";
    private static final String APPLICATION = "gnap-caep-risc-java-demo";
    private static final String PEP = "pep-gnap-java";
    private static final String VERIFICATION = Events.VERIFICATION;

    @Test
    void demoFlowMatchesThePolicy() throws Exception {
        Demo.release();
        Fixture demo = null;
        try {
            demo = Fixture.start();
            for (String path : List.of("/attribute-protected", "/orders/42")) {
                Page signedOut = demo.call("GET", path, null);
                assertEquals(401, signedOut.status, signedOut.body);
                assertTrue(signedOut.body.contains("<h1>Sign in first</h1>"), signedOut.body);
            }
            Browser allowed = demo.signIn(ALLOWED);
            demo.waitReady();
            Page home = allowed.call("GET", "/");
            assertEquals(200, home.status, home.body);
            assertTrue(home.body.contains("<h1>Signed in as " + ALLOWED + "</h1>"), home.body);
            assertTrue(home.body.contains("role=\"tablist\""), home.body);
            assertTrue(home.body.contains(">Identity<"), home.body);
            assertTrue(home.body.contains("CAEP &amp; RISC events"), home.body);
            assertTrue(home.body.contains(">Policy enforcement<"), home.body);

            Page events = allowed.call("GET", "/?tab=events");
            assertEquals(200, events.status, events.body);
            assertTrue(events.body.contains("Request verification event"), events.body);
            assertTrue(events.body.contains("No CAEP or RISC event yet."), events.body);
            assertEquals(0, countOf(events.body, "class=\"log-item\""), events.body);
            requireCounts(allowed.call("GET", "/?tab=pep").body, 0, 0, 0);

            Page asked = allowed.call("POST", "/signals/verify");
            assertEquals(303, asked.status, asked.body);
            assertTrue(asked.header("location").contains("verify=sent"), asked.header("location"));
            String reported = demo.waitForVerification(allowed);
            assertEquals(1, countOf(reported, "class=\"log-item\""), reported);
            assertTrue(reported.contains(VERIFICATION), reported);

            Page attribute = allowed.call("GET", "/attribute-protected");
            assertEquals(200, attribute.status, attribute.body);
            assertTrue(attribute.body.contains("<h1>Allowed</h1>"), attribute.body);
            assertTrue(attribute.body.contains("your <code>attr1</code> is <code>abc123</code>"), attribute.body);
            Page order = allowed.call("GET", "/orders/42");
            assertEquals(200, order.status, order.body);
            assertTrue(order.body.contains("<h1>Order 42</h1>"), order.body);
            assertTrue(order.body.contains("The PEP permitted <code>read</code>."), order.body);
            Page write = allowed.call("POST", "/orders/42");
            assertEquals(403, write.status, write.body);
            assertTrue(write.body.contains("<h1>Not allowed</h1>"), write.body);
            requireCounts(allowed.call("GET", "/?tab=pep").body, 3, 2, 1);

            Browser denied = demo.signIn(DENIED);
            Page deniedHome = denied.call("GET", "/");
            assertEquals(200, deniedHome.status, deniedHome.body);
            assertTrue(deniedHome.body.contains("<h1>Signed in as " + DENIED + "</h1>"), deniedHome.body);
            assertTrue(deniedHome.body.contains(">Policy enforcement<"), deniedHome.body);
            requireCounts(denied.call("GET", "/?tab=pep").body, 3, 2, 1);

            Page deniedAttribute = denied.call("GET", "/attribute-protected");
            assertEquals(403, deniedAttribute.status, deniedAttribute.body);
            assertTrue(deniedAttribute.body.contains("<h1>Not allowed</h1>"), deniedAttribute.body);
            Page deniedOrder = denied.call("GET", "/orders/42");
            assertEquals(200, deniedOrder.status, deniedOrder.body);
            assertTrue(deniedOrder.body.contains("<h1>Order 42</h1>"), deniedOrder.body);
            assertTrue(deniedOrder.body.contains("The PEP permitted <code>read</code>."), deniedOrder.body);
            Page deniedWrite = denied.call("POST", "/orders/42");
            assertEquals(403, deniedWrite.status, deniedWrite.body);
            assertTrue(deniedWrite.body.contains("<h1>Not allowed</h1>"), deniedWrite.body);
            requireCounts(denied.call("GET", "/?tab=pep").body, 6, 3, 3);
        } finally {
            Demo.release();
            if (demo != null) demo.close();
        }
    }

    private static void requireCounts(String body, int decisions, int allowed, int refused) {
        for (String part : List.of(
                "<th>decisions</th><td>" + decisions + "</td>",
                "<th>allowed</th><td>" + allowed + "</td>",
                "<th>refused</th><td>" + refused + "</td>",
                "<th>holdsPolicy</th><td>true</td>",
                "<th>policyCount</th><td>1</td>",
                "<th>name</th><td>" + PEP + "</td>")) {
            assertTrue(body.contains(part), "missing " + part + " in " + body);
        }
        assertNoLastError(body);
    }

    /** An empty lastError row is absent or blank. A set error fails the flow. */
    private static void assertNoLastError(String body) {
        String needle = "<th>lastError</th><td>";
        int at = body.indexOf(needle);
        if (at < 0) return;
        int end = body.indexOf("</td>", at);
        String value = end < 0 ? body.substring(at) : body.substring(at + needle.length(), end);
        assertTrue(value.isEmpty(), "lastError " + value);
    }

    private static int countOf(String body, String needle) {
        int count = 0;
        int from = 0;
        while (true) {
            int at = body.indexOf(needle, from);
            if (at < 0) return count;
            count++;
            from = at + needle.length();
        }
    }

    private static final class Fixture implements AutoCloseable {
        final String origin;
        final Pdp pdp;
        private final HttpServer demo;
        private final As server;

        private Fixture(String origin, HttpServer demo, As server, Pdp pdp) {
            this.origin = origin;
            this.demo = demo;
            this.server = server;
            this.pdp = pdp;
        }

        static Fixture start() throws Exception {
            As server = As.start();
            Pdp pdp = Pdp.start();
            HttpServer demo = null;
            try {
                X509Gen.KeyPairPem client = X509Gen.createSelfSigned("gnap-demo-flow");
                Path dir = Files.createTempDirectory("gnap-demo-flow-");
                Path key = dir.resolve("pep-key.pem");
                Files.writeString(key, pemOf(ec()));
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("grantEndpoint", server.origin + "/gnap");
                doc.put("application", APPLICATION);
                doc.put("allowInsecure", true);
                doc.put("access", List.of("ssf.read", "ssf.manage"));
                doc.put("keyProof", "httpsig");
                doc.put("privateKey", client.privateKeyPem);
                doc.put("certificate", client.certificatePem);
                doc.put("finishUri", "http://127.0.0.1:3000/callback");
                doc.put("useInstanceId", false);
                doc.put("idTokenIssuer", server.origin);
                Map<String, Object> ssf = new LinkedHashMap<>();
                ssf.put("transmitter", server.origin);
                ssf.put("pollIntervalMs", 50);
                ssf.put("addSubjects", false);
                doc.put("ssf", ssf);
                Map<String, Object> pep = new LinkedHashMap<>();
                pep.put("name", PEP);
                pep.put("mode", "local");
                pep.put("assertionKey", key.toAbsolutePath().toString());
                pep.put("pdpUrl", pdp.origin);
                pep.put("application", APPLICATION);
                pep.put("pollIntervalMs", 60000);
                pep.put("heartbeatIntervalMs", 60000);
                pep.put("signals", false);
                doc.put("pep", pep);
                Path file = dir.resolve("gnap.json");
                Files.writeString(file, Json.dumps(doc));
                demo = Demo.serve(new InetSocketAddress("127.0.0.1", 0), "", false, file);
                return new Fixture("http://127.0.0.1:" + demo.getAddress().getPort(), demo, server, pdp);
            } catch (Exception err) {
                if (demo != null) demo.stop(0);
                server.close();
                pdp.close();
                Demo.release();
                throw err;
            }
        }

        /** A new browser, so the previous session cookie is not sent. */
        Browser signIn(String user) throws Exception {
            Browser browser = new Browser(origin);
            Page login = browser.call("GET", "/login");
            assertEquals(302, login.status, login.body);
            String approve = login.header("location")
                    + "?user=" + URLEncoder.encode(user, StandardCharsets.UTF_8)
                    + "&finish=" + URLEncoder.encode(origin + "/callback", StandardCharsets.UTF_8);
            Page back = browser.fetch("GET", approve);
            assertEquals(302, back.status, back.body);
            Page callback = browser.fetch("GET", back.header("location"));
            assertEquals(303, callback.status, callback.body);
            assertFalse(browser.cookie("gsid") == null, "the session cookie is set");
            return browser;
        }

        void waitReady() throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            String last = "";
            Browser probe = new Browser(origin);
            while (System.nanoTime() < deadline) {
                Page page = probe.call("GET", "/live-status");
                last = page.body;
                Map<String, Object> body = Json.map(Json.parse(page.body));
                Map<String, Object> pep = body == null ? null : Json.map(body.get("pep"));
                String receiver = body == null || body.get("receiver") == null ? "" : String.valueOf(body.get("receiver"));
                Object error = pep == null ? null : pep.get("lastError");
                if (error != null && !String.valueOf(error).isBlank()) {
                    throw new AssertionError("pep lastError: " + error + " calls " + pdp.rejected);
                }
                if (receiver.startsWith("not running")) throw new AssertionError(receiver + " calls " + pdp.rejected);
                if (pep != null && pep.get("holdsPolicy") == Boolean.TRUE && receiver.contains("polling")) return;
                Thread.sleep(50);
            }
            throw new AssertionError("the demo never held the policy with a polling receiver: " + last + " calls " + pdp.rejected);
        }

        String waitForVerification(Browser browser) throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = browser.call("GET", "/?tab=events");
                last = page.body;
                int rows = countOf(last, "class=\"log-item\"");
                if (rows > 1) throw new AssertionError("more than one log row: " + last);
                if (rows == 1 && last.contains(VERIFICATION)) return last;
                Thread.sleep(50);
            }
            throw new AssertionError("the verification event was not reported as a log row: " + last);
        }

        Page call(String method, String path, Browser browser) throws Exception {
            return browser == null ? new Browser(origin).call(method, path) : browser.call(method, path);
        }

        @Override
        public void close() {
            if (demo != null) demo.stop(0);
            server.close();
            pdp.close();
        }
    }

    /**
     * One browser's cookie jar. The JDK CookieManager drops a cookie whose
     * Path is not a prefix of the request, so the jar is kept here.
     */
    private static final class Browser {
        private final String origin;
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();
        private final Map<String, String> jar = new LinkedHashMap<>();

        Browser(String origin) {
            this.origin = origin;
        }

        String cookie(String name) {
            return jar.get(name);
        }

        Page call(String method, String path) throws Exception {
            return fetch(method, origin + path);
        }

        Page fetch(String method, String url) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30));
            if (url.startsWith(origin) && !jar.isEmpty()) {
                StringBuilder header = new StringBuilder();
                for (Map.Entry<String, String> cookie : jar.entrySet()) {
                    if (header.length() > 0) header.append("; ");
                    header.append(cookie.getKey()).append('=').append(cookie.getValue());
                }
                builder.header("cookie", header.toString());
            }
            HttpRequest request = "POST".equals(method) ? builder.POST(HttpRequest.BodyPublishers.noBody()).build() : builder.GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            for (String set : response.headers().allValues("set-cookie")) {
                String pair = set.split(";", 2)[0];
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                if (value.isEmpty() || set.contains("Max-Age=0")) jar.remove(name);
                else jar.put(name, value);
            }
            return new Page(response.statusCode(), response.headers().map(), response.body());
        }
    }

    private static final class Page {
        final int status;
        final Map<String, List<String>> headers;
        final String body;

        Page(int status, Map<String, List<String>> headers, String body) {
            this.status = status;
            this.headers = headers;
            this.body = body;
        }

        String header(String name) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name) && !entry.getValue().isEmpty()) return entry.getValue().get(0);
            }
            return "";
        }
    }

    /** Stub authorization server and Shared Signals transmitter. SSF calls use a GNAP grant, not a bearer token. */
    private static final class As {
        final String origin;
        private final HttpServer server;
        private final ExecutorService pool;
        private final RSAPrivateKey idKey;
        private final RSAPrivateKey setKey;
        private final Map<String, Object> idJwk;
        private final Map<String, Object> setJwk;
        private final AtomicInteger grants = new AtomicInteger();
        private final Map<Integer, String> nonces = new ConcurrentHashMap<>();
        private final Map<String, String> sets = new ConcurrentHashMap<>();
        private final List<String> order = new CopyOnWriteArrayList<>();

        private As(String origin, HttpServer server, ExecutorService pool, RSAPrivateKey idKey, RSAPrivateKey setKey, Map<String, Object> idJwk, Map<String, Object> setJwk) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
            this.idKey = idKey;
            this.setKey = setKey;
            this.idJwk = idJwk;
            this.setJwk = setJwk;
        }

        static As start() throws Exception {
            KeyPair id = rsa();
            KeyPair set = rsa();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("gnap-demo-flow-as");
            server.setExecutor(pool);
            As as = new As("http://127.0.0.1:" + server.getAddress().getPort(), server, pool,
                    (RSAPrivateKey) id.getPrivate(), (RSAPrivateKey) set.getPrivate(), jwk((RSAPublicKey) id.getPublic(), "id1"), jwk((RSAPublicKey) set.getPublic(), "k1"));
            server.createContext("/", as::handle);
            server.start();
            return as;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String path = exchange.getRequestURI().getPath();
                String method = exchange.getRequestMethod();
                if (path.startsWith("/ssf")) {
                    String auth = exchange.getRequestHeaders().getFirst("Authorization");
                    if (auth == null || !auth.startsWith("GNAP ")) {
                        json(exchange, 401, Map.of("error", "invalid_token"));
                        return;
                    }
                }
                if ("OPTIONS".equals(method) && "/gnap".equals(path)) {
                    Map<String, Object> meta = new LinkedHashMap<>();
                    meta.put("grant_request_endpoint", origin + "/gnap");
                    meta.put("interaction_start_modes_supported", List.of("redirect"));
                    meta.put("interaction_finish_methods_supported", List.of("redirect"));
                    meta.put("key_proofs_supported", List.of("httpsig"));
                    meta.put("sub_id_formats_supported", List.of("iss_sub"));
                    meta.put("assertion_formats_supported", List.of("id_token"));
                    json(exchange, 200, meta);
                    return;
                }
                if ("POST".equals(method) && "/gnap".equals(path)) {
                    Map<String, Object> body = Json.map(Json.parse(text));
                    Map<String, Object> interact = body == null ? null : Json.map(body.get("interact"));
                    if (interact == null) {
                        json(exchange, 200, Map.of("access_token", Map.of("value", "client-token", "access", List.of("ssf.read", "ssf.manage"), "expires_in", 3600)));
                        return;
                    }
                    int n = grants.incrementAndGet();
                    nonces.put(n, String.valueOf(Json.map(interact.get("finish")).get("nonce")));
                    json(exchange, 200, Map.of(
                            "interact", Map.of("redirect", origin + "/interact/" + n, "finish", "server-" + n),
                            "continue", Map.of("uri", origin + "/continue/" + n, "wait", 0, "access_token", Map.of("value", "cont-" + n))));
                    return;
                }
                if ("GET".equals(method) && path.startsWith("/interact/")) {
                    int n = Integer.parseInt(path.substring("/interact/".length()));
                    Map<String, String> query = form(exchange.getRequestURI().getRawQuery());
                    String ref = "ref-" + query.get("user") + "-" + n;
                    String hash = Hashes.interactionHash(nonces.get(n), "server-" + n, ref, origin + "/gnap");
                    exchange.getResponseHeaders().set("Location", query.get("finish") + "?hash=" + URLEncoder.encode(hash, StandardCharsets.UTF_8) + "&interact_ref=" + URLEncoder.encode(ref, StandardCharsets.UTF_8));
                    exchange.sendResponseHeaders(302, -1);
                    return;
                }
                if ("POST".equals(method) && path.startsWith("/continue/")) {
                    int n = Integer.parseInt(path.substring("/continue/".length()));
                    String ref = String.valueOf(Json.map(Json.parse(text)).get("interact_ref"));
                    String person = ref.substring(4, ref.lastIndexOf('-'));
                    json(exchange, 200, continued(person, n));
                    return;
                }
                if ("DELETE".equals(method)) {
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                if ("GET".equals(method) && "/.well-known/openid-configuration".equals(path)) {
                    json(exchange, 200, Map.of("issuer", origin, "jwks_uri", origin + "/jwks"));
                    return;
                }
                if ("GET".equals(method) && "/.well-known/ssf-configuration".equals(path)) {
                    Map<String, Object> doc = new LinkedHashMap<>();
                    doc.put("issuer", origin);
                    doc.put("jwks_uri", origin + "/jwks");
                    doc.put("configuration_endpoint", origin + "/ssf/stream");
                    doc.put("verification_endpoint", origin + "/ssf/verify");
                    doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
                    json(exchange, 200, doc);
                    return;
                }
                if ("GET".equals(method) && "/jwks".equals(path)) {
                    json(exchange, 200, Map.of("keys", List.of(idJwk, setJwk)));
                    return;
                }
                if ("/ssf/stream".equals(path) && "GET".equals(method)) {
                    json(exchange, 200, List.of());
                    return;
                }
                if ("/ssf/stream".equals(path) && ("POST".equals(method) || "PATCH".equals(method))) {
                    Map<String, Object> doc = Json.map(Json.parse(text));
                    Object requested = doc == null ? null : doc.get("events_requested");
                    json(exchange, "POST".equals(method) ? 201 : 200, stream(requested));
                    return;
                }
                if ("/ssf/verify".equals(path) && "POST".equals(method)) {
                    enqueue(text);
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                if (path.startsWith("/ssf/poll/") && "POST".equals(method)) {
                    json(exchange, 200, poll(text));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found"));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }

        private Map<String, Object> continued(String person, int n) throws Exception {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("access_token", Map.of("value", "access-" + person, "access", List.of("ssf.read"), "expires_in", 3600));
            body.put("continue", Map.of("uri", origin + "/grant/" + n, "access_token", Map.of("value", "cont-next-" + n)));
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("sub_ids", List.of(Map.of("format", "iss_sub", "iss", origin, "sub", person)));
            subject.put("assertions", List.of(Map.of("format", "id_token", "value", idToken(person))));
            body.put("subject", subject);
            return body;
        }

        private String idToken(String person) throws Exception {
            long now = System.currentTimeMillis() / 1000;
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("iss", origin);
            claims.put("aud", APPLICATION);
            claims.put("sub", person);
            claims.put("exp", now + 600);
            claims.put("iat", now);
            claims.put("username", person);
            claims.put("acr", "mfa");
            claims.put("email", person + "@example.com");
            return jwt(claims, idKey, "id1", "JWT");
        }

        private Map<String, Object> stream(Object requested) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("stream_id", "ssf-demo");
            out.put("iss", origin);
            out.put("aud", APPLICATION);
            out.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", origin + "/ssf/poll/ssf-demo"));
            out.put("events_requested", requested == null ? List.of() : requested);
            out.put("events_delivered", requested == null ? List.of() : requested);
            return out;
        }

        private void enqueue(String text) throws Exception {
            Map<String, Object> doc = Json.map(Json.parse(text));
            String state = doc == null || doc.get("state") == null ? "" : String.valueOf(doc.get("state"));
            byte[] raw = new byte[16];
            new SecureRandom().nextBytes(raw);
            StringBuilder jti = new StringBuilder();
            for (byte one : raw) jti.append(String.format("%02x", one));
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("iss", origin);
            payload.put("aud", APPLICATION);
            payload.put("jti", jti.toString());
            payload.put("iat", System.currentTimeMillis() / 1000);
            payload.put("events", Map.of(VERIFICATION, Map.of("state", state)));
            sets.put(jti.toString(), jwt(payload, setKey, "k1", "secevent+jwt"));
            order.add(jti.toString());
        }

        private Map<String, Object> poll(String text) {
            Map<String, Object> doc = text == null || text.isBlank() ? Map.of() : Json.map(Json.parse(text));
            Object ack = doc == null ? null : doc.get("ack");
            if (ack instanceof List<?> ids) for (Object id : ids) sets.remove(String.valueOf(id));
            Map<String, String> ready = new LinkedHashMap<>();
            for (String jti : order) {
                String token = sets.get(jti);
                if (token != null) ready.put(jti, token);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sets", ready);
            out.put("moreAvailable", false);
            return out;
        }

        private String jwt(Map<String, Object> payload, RSAPrivateKey key, String kid, String typ) throws Exception {
            String header = Json.b64url(Json.dumps(Map.of("alg", "RS256", "kid", kid, "typ", typ)).getBytes(StandardCharsets.UTF_8));
            String body = Json.b64url(Json.dumps(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update((header + "." + body).getBytes(StandardCharsets.US_ASCII));
            return header + "." + body + "." + Json.b64url(signature.sign());
        }
    }

    /** The local PEP's PDP: a DPoP token, the orders policy, the catalogue, the PIP, and audit. */
    private static final class Pdp {
        final String origin;
        final List<String> rejected = new CopyOnWriteArrayList<>();
        private final HttpServer server;
        private final ExecutorService pool;

        private Pdp(String origin, HttpServer server, ExecutorService pool) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
        }

        static Pdp start() throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("gnap-demo-flow-pdp");
            server.setExecutor(pool);
            Pdp pdp = new Pdp("http://127.0.0.1:" + server.getAddress().getPort(), server, pool);
            server.createContext("/", pdp::handle);
            server.start();
            return pdp;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().getPath();
                if ("POST".equals(method) && "/oauth2/token".equals(path)) {
                    json(exchange, 200, Map.of("access_token", "tok-xacml:pep", "token_type", "DPoP", "expires_in", 300));
                    return;
                }
                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                String proof = exchange.getRequestHeaders().getFirst("DPoP");
                if (authorization == null || !authorization.startsWith("DPoP ") || proof == null || proof.isEmpty()) {
                    rejected.add(method + " " + path + " " + new ArrayList<>(exchange.getRequestHeaders().keySet()));
                    json(exchange, 401, Map.of("error", "invalid_token"));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/register".equals(path)) {
                    json(exchange, 201, Map.of("registered", true, "name", PEP, "created", true));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/heartbeat".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", true, "name", PEP, "syncToken", "p1", "current", true));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/policies".equals(path)) {
                    if (noneMatch(exchange, "p1")) {
                        exchange.getResponseHeaders().set("ETag", "\"p1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"p1\"");
                    json(exchange, 200, Map.of("syncToken", "p1", "root", "orders", "policies", List.of(ordersPolicy()), "withheld", List.of(), "note", ""));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/authzen-catalogue".equals(path)) {
                    if (noneMatch(exchange, "c1")) {
                        exchange.getResponseHeaders().set("ETag", "\"c1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"c1\"");
                    json(exchange, 200, catalogue());
                    return;
                }
                if ("POST".equals(method) && "/xacml/pip".equals(path)) {
                    String value = text.contains(">" + ALLOWED + "<") ? "abc123" : "not-abc123";
                    byte[] body = pipAttr1(value).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/xml");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                    return;
                }
                if ("POST".equals(method) && "/admin-api/pep-audit".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", 1, "recorded", 1, "duplicates", 0, "ignored", 0, "recording", true));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found", "path", path));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }
    }

    private static boolean noneMatch(HttpExchange exchange, String tag) {
        String match = exchange.getRequestHeaders().getFirst("If-None-Match");
        return match != null && match.contains(tag);
    }

    private static Map<String, Object> catalogue() {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("enabled", true);
        settings.put("resolveSubjectTypes", List.of("user"));
        settings.put("batchEnabled", true);
        settings.put("maxEvaluations", 100);
        settings.put("maxBodyBytes", 65536);
        settings.put("returnReasons", false);
        settings.put("obligationsProfile", false);
        settings.put("tokenExchange", false);
        settings.put("tokenExchangeDetailTypes", List.of());
        settings.put("tokenExchangeTokenTypes", List.of());
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("syncToken", "c1");
        doc.put("realm", "demo");
        doc.put("rows", List.of(Map.of("object", "subject", "property", "acr", "attributeId", "urn:example:acr")));
        doc.put("leftOut", 0);
        doc.put("settings", settings);
        doc.put("note", "");
        return doc;
    }

    private static Map<String, Object> ordersPolicy() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("name", "orders");
        row.put("policyId", "urn:example:pepdemo-orders");
        row.put("kind", "Policy");
        row.put("version", "1.0");
        row.put("combiningAlgId", "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable");
        row.put("isRoot", true);
        row.put("description", "");
        row.put("document", ordersDocument());
        return row;
    }

    private static String ordersDocument() {
        String ns = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
        String xs = "http://www.w3.org/2001/XMLSchema#string";
        String action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        String resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
        String subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
        String match = "urn:oasis:names:tc:xacml:1.0:function:string-equal";
        String readOrder = "<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "order")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\""
                + subject + "\" AttributeId=\"urn:example:acr\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>";
        String readAttr = "<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\""
                + xs + "\">abc123</AttributeValue><AttributeDesignator Category=\"" + subject + "\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply></Condition></Rule>";
        return "<Policy " + ns + " PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>"
                + readOrder + readAttr + "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";
    }

    private static String equals(String match, String xs, String category, String id, String value) {
        return "<Match MatchId=\"" + match + "\"><AttributeValue DataType=\"" + xs + "\">" + value + "</AttributeValue><AttributeDesignator Category=\""
                + category + "\" AttributeId=\"" + id + "\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Match>";
    }

    private static String pipAttr1(String value) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">"
                + value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
    }

    private static void json(HttpExchange exchange, int status, Object body) throws IOException {
        byte[] bytes = Json.dumps(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static Map<String, String> form(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        for (String part : text.split("&")) {
            int at = part.indexOf('=');
            out.put(URLDecoder.decode(at < 0 ? part : part.substring(0, at), StandardCharsets.UTF_8), URLDecoder.decode(at < 0 ? "" : part.substring(at + 1), StandardCharsets.UTF_8));
        }
        return out;
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static Map<String, Object> jwk(RSAPublicKey publicKey, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("n", Json.b64url(unsigned(publicKey.getModulus())));
        jwk.put("e", Json.b64url(unsigned(publicKey.getPublicExponent())));
        jwk.put("kid", kid);
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        return jwk;
    }

    private static byte[] unsigned(BigInteger number) {
        byte[] raw = number.toByteArray();
        if (raw[0] == 0) raw = java.util.Arrays.copyOfRange(raw, 1, raw.length);
        return raw;
    }

    private static byte[] ec() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair().getPrivate().getEncoded();
    }

    private static String pemOf(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }

    private static ExecutorService daemon(String name) {
        return Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, name);
            thread.setDaemon(true);
            return thread;
        });
    }
}
