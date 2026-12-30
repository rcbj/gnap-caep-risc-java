// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.demo;

import com.iyasec.gnap.Caught;
import com.iyasec.gnap.GnapClient;
import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.Subject;
import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.pep.Mode;
import com.iyasec.pep.Pep;
import com.iyasec.pep.Status;
import com.iyasec.gnap.ssf.Events;
import com.iyasec.gnap.ssf.SessionIndex;
import com.iyasec.gnap.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/**
 * A small GNAP sign-in demo. PORT is the bind port. Loopback finish URLs follow it.
 * PUBLIC_URL or --public-url replaces the origin and keeps the path.
 * GET /live-status is the sign-in, the Shared Signals events, and the embedded PEP's
 * status. It has no tokens. GET /pep-status is that PEP status for a signed-in browser.
 *
 * <p>Requests are served concurrently on a thread pool. Each browser's state is
 * its own entry in {@link #SESSIONS}, keyed by its cookie; nothing about one
 * user is kept in a process-wide field. The GNAP client is built once, before
 * the server listens. The Shared Signals receiver authenticates with this
 * client's own grant, never with a person's. A session-revoked event ends only
 * the sessions of the person or email it names. Every signed-in user sees every
 * event in the live list. A browser holds one session: a sign-in that finishes
 * while another of the same browser's finishes is revoked rather than placed,
 * and a new sign-in ends the session the browser already had.
 */
public final class Demo {
    private static final Path HERE = Path.of("demo");
    /**
     * The session cookie and the sign-in-in-flight cookie. Browsers do not separate
     * cookies by port, so a generic name (gsid, sid, aset) is overwritten by another
     * demo on the same host; these names are this repository's own.
     */
    static final String SESSION_COOKIE = "gnap_caep_risc_java_sid";
    static final String PENDING_COOKIE = "gnap_caep_risc_java_pending";
    private static final byte[] SECRET = secret();
    private static volatile GnapClient gnap;
    private static volatile String gnapError;
    private static volatile SignalsReceiver receiver;
    /** The receiver's own client grant (RFC 9635 section 1.6.3), rotated in place. Guarded by RECEIVER_LOCK. */
    private static GnapClient.Grant receiverGrant;
    /**
     * Set when the transmitter answered 401 to receiverGrant's token (its grant was
     * revoked or finalized): the next headers call requests a new client grant.
     * Guarded by RECEIVER_LOCK.
     */
    private static boolean receiverGrantDropped;
    private static final Object CLIENT_LOCK = new Object();
    private static final Object RECEIVER_LOCK = new Object();
    /** Set by {@link #serve} from the public URL: the cookies carry Secure on https. */
    private static volatile boolean secureCookies;
    static final Map<String, Session> SESSIONS = new ConcurrentHashMap<>();
    /**
     * The one session each browser's sign-in flow placed, by flow id. A
     * browser's sign-ins share a flow (the pending cookie (PENDING_COOKIE) carries it from one
     * /login to the next), so when two of them finish at once only the first
     * places a session; the other's grant is revoked. An entry lives exactly as
     * long as its session.
     */
    static final Map<String, String> FLOWS = new ConcurrentHashMap<>();
    private static final List<Map<String, String>> LIVE_EVENTS = new CopyOnWriteArrayList<>();
    private static volatile String receiverState = "";

    private Demo() {}

    public static void main(String[] args) throws Exception {
        String publicUrl = System.getenv("PUBLIC_URL");
        boolean given = publicUrl != null && !publicUrl.isBlank();
        for (int i = 0; i < args.length; i++) {
            if ("--public-url".equals(args[i]) && i + 1 < args.length) {
                publicUrl = args[++i];
                given = true;
            }
        }
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "3000"));
        String configPath = System.getenv().getOrDefault("GNAP_CONFIG", HERE.resolve("gnap.json").toString());
        serve(new InetSocketAddress(port), publicUrl, given, Path.of(configPath));
        System.out.println("gnap-caep-risc demo on port " + port + ", configuration " + configPath);
    }

    /**
     * Binds, builds the GNAP client for that port, then starts serving on a
     * thread pool. The client is built BEFORE the server accepts a request.
     * A client that cannot be built yet is retried by the first request that
     * needs it, under a lock.
     */
    static HttpServer serve(InetSocketAddress address, String publicUrl, boolean explicit, Path configPath) throws IOException {
        String published = publicUrl == null ? "" : publicUrl.replaceAll("/+$", "");
        secureCookies = published.startsWith("https://");
        HttpServer server = HttpServer.create(address, 0);
        int port = server.getAddress().getPort();
        tryClient(configPath, port, published, explicit);
        server.createContext("/", exchange -> {
            try {
                handle(exchange, port, published, explicit, configPath);
            } catch (Exception err) {
                Caught.error(err);
                byte[] body = page("Error", "<h1>Something went wrong</h1><p>" + esc(err.getMessage()) + "</p>").getBytes(StandardCharsets.UTF_8);
                write(exchange, 500, body, "text/html; charset=utf-8", null);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        return server;
    }

    private static void handle(HttpExchange exchange, int port, String publicUrl, boolean given, Path config) throws Exception {
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        if ("/healthz".equals(path) && "GET".equals(method)) {
            write(exchange, 200, "ok".getBytes(StandardCharsets.UTF_8), "text/plain", null);
            return;
        }
        if ("/live-status".equals(path) && "GET".equals(method)) {
            liveStatus(exchange);
            return;
        }
        if ("/styles.css".equals(path)) {
            sendFile(exchange, HERE.resolve("public/styles.css"), "text/css; charset=utf-8");
            return;
        }
        if ("/app.js".equals(path)) {
            sendFile(exchange, HERE.resolve("public/app.js"), "text/javascript; charset=utf-8");
            return;
        }
        if ("/menu.js".equals(path)) {
            sendFile(exchange, HERE.resolve("public/menu.js"), "text/javascript; charset=utf-8");
            return;
        }
        if ("/pep-status".equals(path) && "GET".equals(method)) {
            pepStatus(exchange);
            return;
        }
        if ("/".equals(path) && "GET".equals(method)) {
            home(exchange, config, port, publicUrl, given);
            return;
        }
        if ("/login".equals(path) && "GET".equals(method)) {
            login(exchange, config, port, publicUrl, given);
            return;
        }
        if ("/callback".equals(path) && "GET".equals(method)) {
            callback(exchange, config, port, publicUrl, given);
            return;
        }
        if ("/logout".equals(path) && "POST".equals(method)) {
            logout(exchange);
            return;
        }
        if ("/signals/verify".equals(path) && "POST".equals(method)) {
            verifySignal(exchange);
            return;
        }
        if ("/gnap/push".equals(path) && "POST".equals(method)) {
            push(exchange, config, port, publicUrl, given);
            return;
        }
        if ("/attribute-protected".equals(path)) {
            attributeProtected(exchange, config, port, publicUrl, given);
            return;
        }
        if (path.startsWith("/orders/")) {
            String id = path.substring("/orders/".length());
            if (!id.isEmpty() && !id.contains("/")) {
                order(exchange, method, id, config, port, publicUrl, given);
                return;
            }
        }
        write(exchange, 404, page("Not found", "<h1>Not found</h1>").getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
    }

    private static void home(HttpExchange exchange, Path config, int port, String publicUrl, boolean given) throws Exception {
        GnapClient client = tryClient(config, port, publicUrl, given);
        Session session = session(exchange);
        String pages = client != null && client.pep() != null
                ? "<p><a href=\"/attribute-protected\">Attribute-protected</a> <a href=\"/orders/42\">Order 42</a></p>"
                : "";
        if (session != null && session.person != null) {
            Map<String, String> asked = query(exchange.getRequestURI().getRawQuery());
            String body = signedInDocument(displayName(session.person), pages, asked.get("tab"), asked.get("verify"), pepView(), List.copyOf(LIVE_EVENTS), receiverState);
            write(exchange, 200, page("Signed in", body, session).getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
            return;
        }
        String problem = client == null ? "<p>The GNAP client is not configured yet: " + esc(gnapError == null ? "the key could not be read" : gnapError) + ". Generate the key at the privateKey path, then run scripts/configure_iya_sts.py.</p>" : "";
        String link = client == null ? "" : "<p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with GNAP</a></p>";
        write(exchange, 200, page("GNAP demo", "<h1>GNAP CAEP RISC demo</h1>" + problem + link + pages).getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
    }

    private static void liveStatus(HttpExchange exchange) throws Exception {
        Session session = session(exchange);
        boolean signedIn = session != null && session.person != null;
        String subject = null;
        if (signedIn) {
            subject = displayName(session.person);
            if (subject.isEmpty()) subject = null;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("signedIn", signedIn);
        body.put("subject", subject);
        body.put("receiver", receiverState);
        body.put("events", List.copyOf(LIVE_EVENTS));
        // The embedded PEP's status holds no secret. syncToken is a policy version.
        GnapClient client = gnap;
        if (client != null && client.pep() != null) body.put("pep", pepSummary(client.pep()));
        write(exchange, 200, Json.dumps(body).getBytes(StandardCharsets.UTF_8), "application/json", null);
    }

    static void rememberEvent(SignalsReceiver.Event event) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("type", event.type == null ? "" : event.type);
        row.put("jti", event.jti == null ? "" : event.jti);
        LIVE_EVENTS.add(row);
        if (!Events.SESSION_REVOKED.equals(event.type)) return;
        // The receiver tracks each browser session by its cookie id, so onEnd
        // has already ended the sessions it matched. A session-revoked that
        // names only an IdP session this demo did not see still names a person
        // or an email: end that person's sessions, and nobody else's.
        int ended = endSessionsOf(event.subject);
        if (ended > 0) System.out.println("ssf: session-revoked ended " + ended + " session(s) of the person it names");
    }

    /** Ends the sessions whose person matches the event subject's person (sub) or email. Returns how many. */
    static int endSessionsOf(Map<String, String> subject) {
        if (subject == null) return 0;
        String person = subject.get("person");
        String email = subject.get("email");
        if ((person == null || person.isBlank()) && (email == null || email.isBlank())) return 0;
        int ended = 0;
        for (Map.Entry<String, Session> entry : SESSIONS.entrySet()) {
            Subject.Person who = entry.getValue().person;
            if (who == null) continue;
            boolean same = (person != null && !person.isBlank() && person.equals(who.sub))
                    || (email != null && !email.isBlank() && who.email != null && email.equalsIgnoreCase(who.email));
            if (same && endSession(entry.getKey(), entry.getValue(), false)) ended++;
        }
        return ended;
    }

    /** The account username, else the email, else the subject. The heading and /live-status use this. */
    private static String displayName(Subject.Person person) {
        if (person.uid != null && !person.uid.isBlank()) return person.uid;
        Object claim = person.claims == null ? null : person.claims.get("username");
        if (claim instanceof String text && !text.isBlank()) return text;
        if (person.preferredUsername != null && !person.preferredUsername.isBlank()) return person.preferredUsername;
        if (person.email != null && !person.email.isBlank()) return person.email;
        return person.sub == null ? "" : person.sub;
    }

    private static Map<String, Object> pepSummary(Pep pep) {
        Status status = pep.status();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("name", status.name);
        body.put("mode", status.mode == Mode.LOCAL ? "local" : "central");
        body.put("application", status.application);
        body.put("registered", status.registered);
        body.put("running", status.running);
        body.put("holdsPolicy", status.holdsPolicy);
        body.put("policyCount", status.policyCount);
        body.put("syncToken", status.syncToken == null ? "" : status.syncToken);
        body.put("eventsReceived", status.eventsReceived);
        body.put("eventStream", status.eventStream == null ? "none" : status.eventStream.asString());
        body.put("lastError", status.lastError == null ? "" : status.lastError);
        return body;
    }

    /** GET /pep-status. A signed-in browser only. Nothing in it is a secret. */
    private static void pepStatus(HttpExchange exchange) throws Exception {
        if (session(exchange) == null) {
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            write(exchange, 401, "sign in first".getBytes(StandardCharsets.UTF_8), "text/plain", null);
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        GnapClient client = gnap;
        Pep pep = client == null ? null : client.pep();
        if (pep == null) {
            body.put("enabled", false);
            body.put("why", "no pep section is configured");
        } else {
            Status status = pep.status();
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("held", status.holdsPolicy);
            policy.put("count", status.policyCount);
            policy.put("syncToken", status.syncToken == null ? "" : status.syncToken);
            policy.put("catalogueToken", status.catalogueToken == null ? "" : status.catalogueToken);
            policy.put("eventsReceived", status.eventsReceived);
            policy.put("eventsIgnored", status.eventsIgnored);
            body.put("enabled", true);
            body.put("name", status.name);
            body.put("mode", status.mode == Mode.LOCAL ? "local" : "central");
            body.put("application", status.application);
            body.put("registered", status.registered);
            body.put("running", status.running);
            body.put("eventStream", status.eventStream == null ? "none" : status.eventStream.asString());
            body.put("problems", status.lastError == null ? "" : status.lastError);
            body.put("policy", policy);
        }
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        write(exchange, 200, Json.dumps(body).getBytes(StandardCharsets.UTF_8), "application/json", null);
    }

    /**
     * The signed-in home. {@code pages} is the protected-route links this demo
     * already shows when a PEP is configured. {@code pep} is null when none is.
     */
    static String signedInDocument(String who, String pages, String tab, String verify, Map<String, Object> pep, List<Map<String, String>> events, String receiver) {
        String active = "events".equals(tab) || "pep".equals(tab) ? tab : "identity";
        List<Map<String, String>> recorded = events == null ? List.of() : events;
        String panel = "events".equals(active) ? eventsPanel(recorded, receiver, verify)
                : "pep".equals(active) ? policyPanel(pep) : "";
        return "<h1>Signed in as " + esc(who) + "</h1>" + (pages == null ? "" : pages)
                + tabs("", active, recorded.size())
                + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + active + "\">" + panel + "</div>"
                + "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>";
    }

    static String tabs(String base, String active, int count) {
        String root = base == null ? "" : base;
        String shown = count <= 0 ? "" : String.valueOf(count);
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
                + tab(root, "identity", "Identity", active)
                + tab(root, "events", "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>", active)
                + tab(root, "pep", "Policy enforcement", active)
                + "</nav>";
    }

    private static String tab(String base, String name, String label, String active) {
        boolean on = name.equals(active);
        String current = on ? " aria-current=\"page\"" : "";
        return "<a class=\"page-tab\" role=\"tab\" href=\"" + base + "/?tab=" + name + "\" aria-selected=\"" + on + "\"" + current + ">" + label + "</a>";
    }

    static String eventsPanel(List<Map<String, String>> events, String state, String verify) {
        StringBuilder items = new StringBuilder();
        if (events != null) {
            for (int i = events.size() - 1; i >= 0; i--) {
                Map<String, String> event = events.get(i);
                String type = event.get("type") == null ? "" : event.get("type");
                String jti = event.get("jti") == null ? "" : event.get("jti");
                items.append("<li class=\"log-item\"><p>").append(esc(type)).append("</p><p><small>jti ").append(esc(jti)).append("</small></p></li>");
            }
        }
        String empty = items.length() == 0 ? "<p class=\"empty\">No CAEP or RISC event yet.</p>" : "";
        return verifyNotice(verify)
                + "<p><small>Shared Signals: " + esc(state == null ? "" : state) + "</small></p>"
                + "<form method=\"post\" action=\"/signals/verify\" class=\"inline\" id=\"verify-form\"><button type=\"submit\">Request verification event</button></form>"
                + "<ol class=\"log\" id=\"log\">" + items + "</ol>" + empty;
    }

    static String verifyNotice(String verify) {
        if ("sent".equals(verify)) {
            return "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
        }
        if ("failed".equals(verify)) return "<p class=\"problem\">The transmitter refused the verification request.</p>";
        return "";
    }

    /** The full PEP status for the policy tab. Null when no PEP is configured. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> pepView() {
        GnapClient client = gnap;
        Pep pep = client == null ? null : client.pep();
        if (pep == null) return null;
        try {
            Object raw = com.iyasec.pep.Json.MAPPER.convertValue(pep.status(), Map.class);
            if (!(raw instanceof Map<?, ?> map)) return Map.of("error", "status could not be read");
            Map<String, Object> out = new LinkedHashMap<>();
            map.forEach((key, value) -> out.put(String.valueOf(key), value));
            return out;
        } catch (RuntimeException err) {
            Caught.warn(err);
            return Map.of("error", "status could not be read");
        }
    }

    static String policyPanel(Map<String, ?> status) {
        if (status == null) return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        return "<h2>Policy enforcement</h2>" + pepRows(status);
    }

    /** Four panes from the full PEP status. Denied is {@code refused}, not refused plus unavailable. */
    static String pepRows(Map<String, ?> status) {
        if (status == null) return "";
        StringBuilder out = new StringBuilder();
        String problem = problemText(status.get("lastError"));
        if (problem == null) problem = problemText(status.get("error"));
        if (problem != null) {
            out.append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">")
                    .append(esc(problem)).append("</p></details>");
        }
        boolean local = localMode(status.get("mode"));
        out.append(pane("pep-decisions", "Decisions", decisionRows(status, local)));
        out.append(pane("pep-cached-policy", "Cached policy", cachedPolicyRows(status, local)));
        out.append(pane("pep-the-pep", "The PEP", thePepRows(status)));
        out.append(pane("pep-control-plane", "Control plane", controlRows(status)));
        return out.toString();
    }

    private static String decisionRows(Map<String, ?> status, boolean local) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Decisions", plain(status.get("decisions")));
        fact(rows, "Allowed", plain(status.get("allowed")));
        fact(rows, "Denied", plain(status.get("refused")));
        fact(rows, "Unavailable (no decision; refused)", plain(status.get("unavailable")));
        fact(rows, "Stopped by an obligation", plain(status.get("undischargeable")));
        fact(rows, "Mean time per decision", micros(status.get("meanDecisionMicros")));
        fact(rows, "Slowest decision", micros(status.get("maxDecisionMicros")));
        if (!local) fact(rows, "Permit cache", plain(status.get("permitCacheEntries")) + " held, " + plain(status.get("permitCacheHits")) + " answered from it");
        return rows.toString();
    }

    private static String cachedPolicyRows(Map<String, ?> status, boolean local) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Policies held", local ? plain(status.get("policyCount")) : "— (central mode: iya-sts decides)");
        fact(rows, "Last policy update", ago(status.get("sincePolicyUpdate")));
        fact(rows, "Last pull (changed or not)", ago(status.get("sinceLastPull")));
        fact(rows, "Next scheduled pull", ahead(status.get("untilNextPull")));
        fact(rows, "Pulls", plain(status.get("pulls")) + " (" + plain(status.get("pullsChanged")) + " brought changes, " + plain(status.get("pullFailures")) + " failed)");
        fact(rows, "Policy-change events", plain(status.get("eventsReceived")) + " acted on, " + plain(status.get("eventsIgnored")) + " for another PEP; last " + ago(status.get("sinceLastEvent")));
        fact(rows, "Catalogue claims sent", plain(status.get("catalogueSubjectProperties")));
        if (local) fact(rows, "Policy set version", plain(status.get("syncToken")));
        fact(rows, "Catalogue version", plain(status.get("catalogueToken")));
        return rows.toString();
    }

    private static String thePepRows(Map<String, ?> status) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Name", plain(status.get("name")));
        fact(rows, "Mode", modeLabel(status.get("mode")));
        fact(rows, "Application", plain(status.get("application")));
        fact(rows, "iya-sts", plain(status.get("pdpUrl")));
        fact(rows, "Registered", plain(status.get("registered")));
        fact(rows, "Running", runningText(status));
        fact(rows, "Policy-change events on the stream", streamLabel(status.get("eventStream")));
        fact(rows, "Protocol version", plain(status.get("protocolVersion")));
        fact(rows, "Key thumbprint", plain(status.get("keyThumbprint")));
        return rows.toString();
    }

    private static String controlRows(Map<String, ?> status) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Heartbeats", plain(status.get("heartbeats")) + " (" + plain(status.get("heartbeatFailures")) + " failed)");
        fact(rows, "Last heartbeat", ago(status.get("sinceLastHeartbeat")));
        fact(rows, "Next heartbeat", ahead(status.get("untilNextHeartbeat")));
        fact(rows, "Registrations", plain(status.get("registrations")));
        fact(rows, "Decision records", plain(status.get("recordsQueued")) + " queued, " + plain(status.get("recordsShipped")) + " sent, " + plain(status.get("recordsDropped")) + " dropped");
        return rows.toString();
    }

    private static String pane(String id, String title, String rows) {
        return "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + esc(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
    }

    private static void fact(StringBuilder rows, String label, String value) {
        rows.append("<tr><th>").append(esc(label)).append("</th><td>").append(esc(value)).append("</td></tr>");
    }

    private static String runningText(Map<String, ?> status) {
        String up = ahead(status.get("uptime"));
        if (up.startsWith("in ")) up = up.substring(3);
        return plain(status.get("running")) + " (up " + up + ")";
    }

    /** Mode or an event stream: a string, or an object whose name or value is that string. */
    private static String rawName(Object value) {
        if (value == null) return null;
        if (value instanceof String text) return text;
        if (value instanceof Map<?, ?> map) {
            Object name = map.get("name");
            if (name == null) name = map.get("value");
            if (name instanceof String text && !text.isEmpty()) return text;
            return null;
        }
        return String.valueOf(value);
    }

    private static String modeLabel(Object value) {
        String raw = rawName(value);
        if (raw == null || raw.isEmpty()) return "—";
        if ("local".equalsIgnoreCase(raw)) return "local";
        if ("central".equalsIgnoreCase(raw)) return "central";
        return raw;
    }

    private static boolean localMode(Object value) {
        return "local".equals(modeLabel(value));
    }

    private static String streamLabel(Object value) {
        String raw = rawName(value);
        if (raw == null || raw.isEmpty()) return "—";
        String lower = raw.toLowerCase(Locale.ROOT);
        if ("none".equals(lower) || "requested".equals(lower) || "excluded".equals(lower) || "down".equals(lower)) return lower;
        return raw;
    }

    private static String problemText(Object value) {
        if (!(value instanceof String text) || text.isEmpty()) return null;
        return text;
    }

    private static String plain(Object value) {
        if (value == null) return "—";
        if (value instanceof Boolean flag) return flag ? "yes" : "no";
        if (value instanceof String text) return text.isEmpty() ? "—" : text;
        if (value instanceof Number number) {
            double n = number.doubleValue();
            if (!Double.isNaN(n) && !Double.isInfinite(n) && n == Math.rint(n) && n >= Long.MIN_VALUE && n <= Long.MAX_VALUE) {
                return Long.toString(number.longValue());
            }
            return String.valueOf(value);
        }
        String named = rawName(value);
        return named == null || named.isEmpty() ? "—" : named;
    }

    private static String micros(Object value) {
        if (!(value instanceof Number number)) return "—";
        long m = number.longValue();
        if (m >= 1000) return String.format(Locale.ROOT, "%.1f ms", m / 1000.0);
        return m + " µs";
    }

    private static String ago(Object value) {
        return span(value, true);
    }

    private static String ahead(Object value) {
        return span(value, false);
    }

    /** Milliseconds as a duration. Zero in the past is {@code just now}; zero ahead is {@code now}. */
    private static String span(Object value, boolean ago) {
        if (!(value instanceof Number number)) return "—";
        double n = number.doubleValue();
        if (Double.isNaN(n) || Double.isInfinite(n)) return "—";
        long ms = number.longValue();
        if (ms < 0) ms = 0;
        long seconds = ms / 1000;
        if (seconds == 0) return ago ? "just now" : "now";
        String text;
        if (seconds < 120) text = seconds + " s";
        else if (seconds < 7200) text = (seconds / 60) + " min " + (seconds % 60) + " s";
        else text = (seconds / 3600) + " h " + ((seconds % 3600) / 60) + " min";
        return ago ? text + " ago" : "in " + text;
    }

    /** POST /signals/verify. The receiver's {@code verify} asks the transmitter; the browser comes back to the events tab. */
    private static void verifySignal(HttpExchange exchange) throws Exception {
        Session session = session(exchange);
        if (session == null || session.person == null) {
            exchange.getResponseHeaders().add("Location", "/");
            exchange.getResponseHeaders().add("Cache-Control", "no-store");
            write(exchange, 303, new byte[0], "text/plain", null);
            return;
        }
        String outcome = "failed";
        SignalsReceiver current = receiver;
        if (current != null) {
            try {
                current.verify(Base64.getUrlEncoder().withoutPadding().encodeToString(random(12)));
                outcome = "sent";
            } catch (RuntimeException err) {
                Caught.error(err);
                System.out.println("ssf: verification request refused: " + err.getMessage());
            }
        }
        exchange.getResponseHeaders().add("Location", "/?tab=events&verify=" + outcome);
        exchange.getResponseHeaders().add("Cache-Control", "no-store");
        write(exchange, 303, new byte[0], "text/plain", null);
    }

    private static String siteNav() {
        GnapClient client = gnap;
        boolean pep = client != null && client.pep() != null;
        String extra = pep ? "<a href=\"/attribute-protected\">Attribute-protected</a><a href=\"/orders/42\">Order 42</a>" : "";
        return "<nav class=\"site-nav\" aria-label=\"Demo pages\"><a href=\"/\">Demo home</a>" + extra + "</nav>";
    }

    private static String userMenu(Session session) {
        String name = displayName(session.person);
        String initial = "?";
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                initial = String.valueOf(Character.toUpperCase(c));
                break;
            }
        }
        return "<details class=\"acct-menu\"><summary aria-label=\"Account menu\"><span class=\"avatar\" aria-hidden=\"true\">" + esc(initial) + "</span><span class=\"menu-name\" title=\"" + esc(name) + "\">" + esc(name) + "</span><span class=\"caret\" aria-hidden=\"true\">▾</span></summary>"
                + "<div class=\"menu\" role=\"menu\"><p class=\"menu-head\">Signed in</p>"
                + "<form method=\"post\" action=\"/logout\"><button class=\"menu-row\" type=\"submit\" role=\"menuitem\">Sign out " + esc(name) + "</button></form></div></details>";
    }

    private static void login(HttpExchange exchange, Path config, int port, String publicUrl, boolean given) throws Exception {
        try {
            GnapClient client = client(config, port, publicUrl, given);
            // This browser's sign-in flow: kept from an earlier /login of the
            // same browser that has not finished, else new.
            Map<String, Object> earlier = Json.map(unseal(cookie(exchange, PENDING_COOKIE)));
            String flow = earlier != null && earlier.get("flow") instanceof String text && !text.isBlank() ? text : Json.b64url(random(18));
            GnapClient.GrantResult started = client.requestGrant();
            if (started.grant != null) {
                place(exchange, client, started.grant, flow, null, null);
                return;
            }
            List<String> ids = new ArrayList<>();
            if (earlier != null && earlier.get("ids") instanceof List<?> list) for (Object item : list) ids.add(String.valueOf(item));
            ids.add(started.pending.id);
            while (ids.size() > 5) ids.remove(0);
            String cookie = PENDING_COOKIE + "=" + seal(Json.obj("flow", flow, "ids", ids)) + "; Path=/; Max-Age=600; HttpOnly; SameSite=Lax" + secure();
            exchange.getResponseHeaders().add("Location", started.redirectUrl);
            exchange.getResponseHeaders().add("Cache-Control", "no-store");
            write(exchange, 302, new byte[0], "text/plain", cookie);
        } catch (Exception err) {
            Caught.error(err);
            write(exchange, 400, page("Sign-in failed", "<h1>Sign-in failed</h1><p>" + esc(err.getMessage()) + "</p><p><a href=\"/\">Start again</a></p>").getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
        }
    }

    private static void callback(HttpExchange exchange, Path config, int port, String publicUrl, boolean given) throws Exception {
        Map<String, Object> pending = Json.map(unseal(cookie(exchange, PENDING_COOKIE)));
        List<String> ids = new ArrayList<>();
        if (pending != null && pending.get("ids") instanceof List<?> list) for (Object item : list) ids.add(String.valueOf(item));
        String flow = pending != null && pending.get("flow") instanceof String text && !text.isBlank() ? text : Json.b64url(random(18));
        String clear = PENDING_COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" + secure();
        try {
            Map<String, String> query = query(exchange.getRequestURI().getRawQuery());
            GnapClient client = client(config, port, publicUrl, given);
            GnapClient.Finished done = client.finishRedirect(query, ids);
            if (done.grant.subject == null) throw new GnapError("validation", "the grant has no subject");
            place(exchange, client, done.grant, flow, clear, config);
        } catch (Exception err) {
            Caught.error(err);
            write(exchange, 400, page("Sign-in failed", "<h1>Sign-in failed</h1><p>" + esc(err.getMessage()) + "</p>").getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", clear);
        }
    }

    private static void logout(HttpExchange exchange) throws Exception {
        Map<String, Object> opened = Json.map(unseal(cookie(exchange, SESSION_COOKIE)));
        if (opened != null) {
            String id = String.valueOf(opened.get("id"));
            Session session = SESSIONS.get(id);
            if (session != null) endSession(id, session, true);
        }
        exchange.getResponseHeaders().add("Location", "/");
        write(exchange, 303, new byte[0], "text/plain", SESSION_COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" + secure());
    }

    private static void push(HttpExchange exchange, Path config, int port, String publicUrl, boolean given) throws Exception {
        try {
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            // A push finish has no browser to give a session to, so nothing is
            // tracked for it: there is no session for an event to end.
            client(config, port, publicUrl, given).finishPush(text.isBlank() ? null : Json.parse(text));
            write(exchange, 204, new byte[0], "text/plain", null);
        } catch (Exception err) {
            Caught.error(err);
            write(exchange, 400, Json.dumps(Json.obj("error", err.getMessage())).getBytes(StandardCharsets.UTF_8), "application/json", null);
        }
    }

    /**
     * Gives the browser the session of a finished sign-in, keeping it to ONE
     * session. When another sign-in of the same flow already placed a session
     * (two finishing at once), this grant is revoked and nothing is placed: the
     * browser keeps that one. Otherwise the new session replaces the one the
     * browser already had, which is ended and its grant revoked. Returns the new
     * session id, or null when this sign-in was the one discarded.
     */
    /**
     * Places a signed-in session and sends the browser home with its cookie.
     * With {@code config} the session is tracked for Shared Signals BEFORE
     * the response is written: a session that cannot be tracked is ended and
     * the sign-in fails, so no cookie names a session a revocation cannot
     * reach.
     */
    private static String place(HttpExchange exchange, GnapClient client, GnapClient.Grant grant, String flow, String extra, Path config) throws Exception {
        Map<String, Object> opened = Json.map(unseal(cookie(exchange, SESSION_COOKIE)));
        String prior = opened == null ? null : String.valueOf(opened.get("id"));
        String id = admit(client, grant, flow, config, prior);
        exchange.getResponseHeaders().add("Location", "/");
        if (extra != null) exchange.getResponseHeaders().add("Set-Cookie", extra);
        if (id != null) {
            exchange.getResponseHeaders().add("Set-Cookie", SESSION_COOKIE + "=" + seal(Json.obj("id", id)) + "; Path=/; HttpOnly; SameSite=Lax" + secure());
        }
        write(exchange, 303, new byte[0], "text/plain", null);
        return id;
    }

    /**
     * Records a new session for a grant, tracks it (with {@code config}),
     * and ends the browser's {@code prior} session. Null when this flow has
     * a session already (the grant is revoked). Throws, having ended the new
     * session and revoked its grant, when it cannot be tracked.
     */
    static String admit(GnapClient client, GnapClient.Grant grant, String flow, Path config, String prior) {
        String id = Json.b64url(random(18));
        if (FLOWS.putIfAbsent(flow, id) != null) {
            revoke(client, grant);
            return null;
        }
        Session session = new Session(grant.subject, grant, flow);
        SESSIONS.put(id, session);
        if (config != null) {
            try {
                watch(id, grant, config);
            } catch (RuntimeException err) {
                Caught.error(err);
                endSession(id, session, true);
                throw new GnapError("ssf", "the sign-in could not be tracked for Shared Signals; try again", err);
            }
        }
        if (prior != null) {
            Session replaced = SESSIONS.get(prior);
            if (replaced != null && !prior.equals(id)) endSession(prior, replaced, true);
        }
        return id;
    }

    /**
     * Ends one session: removed, its flow freed, untracked from the Shared
     * Signals receiver and, when {@code revoke}, its grant revoked. False when
     * it had already ended.
     */
    static boolean endSession(String id, Session session, boolean revoke) {
        if (!SESSIONS.remove(id, session)) return false;
        if (session.flow() != null) FLOWS.remove(session.flow(), id);
        untrack(id);
        if (revoke) revoke(gnap, session.grant());
        return true;
    }

    private static void revoke(GnapClient client, GnapClient.Grant grant) {
        if (client == null || grant == null || grant.continuation == null) return;
        try {
            client.revoke(grant);
        } catch (Exception ignored) {
            Caught.error(ignored);
        }
    }

    private static String secure() {
        return secureCookies ? "; Secure" : "";
    }

    private static void order(HttpExchange exchange, String method, String id, Path config, int port, String publicUrl, boolean given) throws Exception {
        Session session = session(exchange);
        if (session == null || session.grant == null) {
            signedOut(exchange);
            return;
        }
        GnapClient client = tryClient(config, port, publicUrl, given);
        if (client == null) {
            refused(exchange, "No decision could be asked for: the GNAP client is not configured.");
            return;
        }
        String action = "GET".equals(method) ? "read" : "write";
        try {
            Decision decision = client.decideGrant(session.grant, Access.of(action, "order", id));
            int status = decision.httpStatus();
            String why = decision.why() == null ? "" : decision.why();
            String title;
            String body;
            if (decision.isPermit()) {
                String note = decision.obligations().isEmpty() ? "" : "<p><small>" + decision.obligations().size() + " obligation(s) to discharge.</small></p>";
                title = "Order";
                body = "<h1>Order " + esc(id) + "</h1><p>The PEP permitted <code>" + esc(action) + "</code>.</p>" + note;
            } else if (decision.kind() == Decision.Kind.DENY) {
                title = "Forbidden";
                body = "<h1>Not allowed</h1><p>The PEP denied <code>" + esc(action) + "</code> on order " + esc(id) + ": " + esc(why) + "</p>";
            } else {
                title = "Forbidden";
                body = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + esc(why) + "</p>";
            }
            noStore(exchange, status, title, body, session);
        } catch (RuntimeException err) {
            Caught.error(err);
            refused(exchange, "The PEP could not decide.");
        }
    }

    private static void attributeProtected(HttpExchange exchange, Path config, int port, String publicUrl, boolean given) throws Exception {
        Session session = session(exchange);
        if (session == null || session.grant == null) {
            signedOut(exchange);
            return;
        }
        GnapClient client = tryClient(config, port, publicUrl, given);
        if (client == null) {
            refused(exchange, "No decision could be asked for: the GNAP client is not configured.");
            return;
        }
        String what = "<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: it is not in your grant or its ID token assertion.</small></p>";
        try {
            Decision decision = client.decideGrant(session.grant, Access.of("read", "attribute-protected", "attr1"));
            int status = decision.httpStatus();
            String why = decision.why() == null ? "" : decision.why();
            String title;
            String body;
            if (decision.isPermit()) {
                title = "Attribute-protected";
                body = "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>" + what;
            } else if (decision.kind() == Decision.Kind.DENY) {
                title = "Forbidden";
                body = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + esc(why) + "</p>" + what;
            } else {
                title = "Forbidden";
                body = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + esc(why) + "</p>" + what;
            }
            noStore(exchange, status, title, body, session);
        } catch (RuntimeException err) {
            Caught.error(err);
            refused(exchange, "The PEP could not decide.");
        }
    }

    private static void signedOut(HttpExchange exchange) throws Exception {
        noStore(exchange, 401, "Sign in", "<h1>Sign in first</h1><p><a class=\"button\" href=\"/login\">Sign in with GNAP</a></p>");
    }

    private static void refused(HttpExchange exchange, String why) throws Exception {
        noStore(exchange, 403, "Forbidden", "<h1>Not allowed</h1><p class=\"problem\">" + esc(why) + "</p>");
    }

    private static void noStore(HttpExchange exchange, int status, String title, String body) throws Exception {
        noStore(exchange, status, title, body, null);
    }

    private static void noStore(HttpExchange exchange, int status, String title, String body, Session session) throws Exception {
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        write(exchange, status, page(title, body, session).getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
    }

    /**
     * Tracks one browser session (its cookie id) for Shared Signals, starting
     * the receiver first if it is not running. The receiver is started once,
     * under a lock, with this client's own grant.
     */
    private static void watch(String sessionId, GnapClient.Grant grant, Path config) {
        SignalsReceiver running = ensureReceiver(config);
        if (running == null || grant == null || grant.subject == null) return;
        running.track(SessionIndex.fromPerson(sessionId, grant.subject, grant.expiresAt));
    }

    private static void untrack(String sessionId) {
        SignalsReceiver running = receiver;
        if (running == null) return;
        try {
            running.untrack(sessionId);
        } catch (Exception ignored) {
            Caught.error(ignored);
        }
    }

    private static SignalsReceiver ensureReceiver(Path config) {
        SignalsReceiver known = receiver;
        if (known != null) return known;
        synchronized (RECEIVER_LOCK) {
            if (receiver != null) return receiver;
            GnapClient client = gnap;
            if (client == null) return null;
            Map<String, Object> raw;
            try { raw = Json.map(Json.parse(Files.readString(config))); } catch (Exception err) {
                Caught.warn(err);
                return null;
            }
            if (raw == null || Boolean.FALSE.equals(raw.get("signals"))) {
                receiverState = "not configured (signals are off)";
                return null;
            }
            Map<String, Object> ssf = Json.map(raw.get("ssf"));
            if (ssf == null || !(ssf.get("transmitter") instanceof String transmitter)) {
                receiverState = "not configured (no ssf block in the configuration file)";
                return null;
            }
            long interval = ssf.get("pollIntervalMs") instanceof Number number ? number.longValue() : 5000L;
            try {
                // The receiver's own grant: this client acting for itself, no person.
                receiverGrant = client.requestClientGrant(null);
            } catch (Exception err) {
                Caught.error(err);
                System.out.println("ssf: not started: the client grant was refused: " + err.getMessage());
                receiverState = "not running: the receiver's client grant was refused: " + err.getMessage();
                return null;
            }
            SignalsReceiver created = new SignalsReceiver(transmitter, (ids, event) -> {
                // The receiver untracks these itself; drop the sessions and free their flows.
                for (String id : ids) {
                    Session ended = SESSIONS.remove(id);
                    if (ended != null && ended.flow() != null) FLOWS.remove(ended.flow(), id);
                }
            }, client.tls(),
                    request -> receiverHeaders(client, request), interval);
            created.setOnUnauthorized(refusal -> {
                if (dropReceiverGrant(refusal.authorization())) {
                    System.out.println("ssf: the transmitter refused the receiver's grant (401); a new one is requested for the next poll");
                }
            });
            created.on("*", Demo::rememberEvent);
            // The same events also forget this client's sign-ins in progress for that person.
            client.attach(created);
            created.setAddSubjects(client.config().addSubjects);
            created.usePep(client.pep());
            try {
                created.start();
                Object streamId = created.stream() == null ? "" : created.stream().get("stream_id");
                receiverState = "polling stream " + streamId + " at " + transmitter;
                receiver = created;
                return created;
            } catch (Exception err) {
                Caught.error(err);
                System.out.println("ssf: not started: " + err.getMessage());
                receiverState = "not running: " + err.getMessage();
                return null;
            }
        }
    }

    /** The receiver's proof headers, from its own grant, rotated when it nears expiry. */
    private static Map<String, String> receiverHeaders(GnapClient client, Map<String, Object> request) {
        GnapClient.Grant grant;
        synchronized (RECEIVER_LOCK) {
            if (receiverGrant == null && receiverGrantDropped) {
                try {
                    receiverGrant = client.requestClientGrant(null);
                    receiverGrantDropped = false;
                } catch (Exception err) {
                    // Refused again: this poll goes without, and the next tries again.
                    Caught.warn(err);
                    return Map.of();
                }
            }
            if (receiverGrant == null) return Map.of();
            try {
                receiverGrant = client.ensureFresh(receiverGrant, null);
            } catch (Exception err) {
                Caught.warn(err);
            }
            grant = receiverGrant;
        }
        return client.authorizationHeaders(grant, String.valueOf(request.get("method")), String.valueOf(request.get("url")), request.get("body") instanceof String body ? body : null);
    }

    /**
     * Drops the receiver's cached grant after the transmitter answered 401 to it, so
     * the next headers call requests a new one. Only when the refused Authorization
     * header still carries the cached grant's token: a 401 to a grant already replaced
     * (a poll and an Add Subject racing) does not throw the new one away.
     */
    static boolean dropReceiverGrant(String authorization) {
        synchronized (RECEIVER_LOCK) {
            GnapClient.Grant held = receiverGrant;
            if (held == null || authorization == null || !authorization.equals("GNAP " + held.accessToken)) return false;
            receiverGrant = null;
            receiverGrantDropped = true;
            return true;
        }
    }

    private static GnapClient client(Path config, int port, String publicUrl, boolean given) throws Exception {
        GnapClient known = gnap;
        if (known != null) return known;
        synchronized (CLIENT_LOCK) {
            if (gnap != null) return gnap;
            try {
                GnapClient built = GnapClient.create(GnapClient.resolve(readRaw(config, port, publicUrl, given), config.getParent()));
                gnapError = null;
                gnap = built;
                return built;
            } catch (Exception err) {
                Caught.error(err);
                gnapError = err instanceof GnapError g ? g.code + ": " + g.getMessage() : err.getMessage();
                throw err;
            }
        }
    }

    private static GnapClient tryClient(Path config, int port, String publicUrl, boolean given) {
        try { return client(config, port, publicUrl, given); } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    /**
     * Stops the process-wide client and receiver and forgets them.
     * {@link #serve} keeps the first client it built, so a later test with
     * another configuration calls this first.
     */
    static void release() {
        GnapClient client;
        synchronized (CLIENT_LOCK) {
            client = gnap;
            gnap = null;
            gnapError = null;
        }
        if (client != null && client.pep() != null) {
            try {
                client.pep().stop();
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
            try {
                client.pep().close();
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
        }
        SignalsReceiver current;
        synchronized (RECEIVER_LOCK) {
            current = receiver;
            receiver = null;
            receiverGrant = null;
            receiverGrantDropped = false;
        }
        if (current != null) {
            try {
                current.stop();
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
        }
        SESSIONS.clear();
        FLOWS.clear();
        LIVE_EVENTS.clear();
        receiverState = "";
    }

    private static Map<String, Object> readRaw(Path config, int port, String publicUrl, boolean given) throws IOException {
        Map<String, Object> raw = Json.map(Json.parse(Files.readString(config)));
        if (raw == null) throw new GnapError("config", "configuration must be a JSON object");
        Map<String, Object> display = Json.map(raw.get("display"));
        Redirects.Moved moved = Redirects.redirectsFor(
                raw.get("finishUri") instanceof String finish ? finish : "",
                display != null && display.get("uri") instanceof String uri ? uri : "",
                publicUrl.isBlank() ? "http://localhost:3000" : publicUrl,
                given,
                port);
        if (moved.finishUri() != null && !moved.finishUri().isBlank()) raw.put("finishUri", moved.finishUri());
        if (display != null && moved.displayUri() != null && !moved.displayUri().isBlank()) {
            display.put("uri", moved.displayUri());
            raw.put("display", display);
        }
        return raw;
    }

    private static void sendFile(HttpExchange exchange, Path path, String type) throws IOException {
        if (!Files.isRegularFile(path)) {
            write(exchange, 404, page("Not found", "<h1>Not found</h1>").getBytes(StandardCharsets.UTF_8), "text/html; charset=utf-8", null);
            return;
        }
        write(exchange, 200, Files.readAllBytes(path), type, null);
    }

    private static void write(HttpExchange exchange, int status, byte[] body, String type, String cookie) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", type);
        if (cookie != null && exchange.getResponseHeaders().getFirst("Set-Cookie") == null) exchange.getResponseHeaders().add("Set-Cookie", cookie);
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) { out.write(body); }
        exchange.close();
    }

    private static String page(String title, String body) {
        return page(title, body, null);
    }

    private static String page(String title, String body, Session session) {
        boolean signedIn = session != null && session.person != null;
        String nav = signedIn ? siteNav() : "";
        String menu = signedIn ? userMenu(session) : "";
        String script = signedIn ? "<script src=\"/menu.js\" defer></script>" : "";
        return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>" + esc(title) + "</title><link rel=\"stylesheet\" href=\"/styles.css\"></head><body><header class=\"topbar\"><a href=\"/\">gnap-caep-risc demo</a>" + nav + menu + "</header><main>" + body + "</main><footer>A server-side application signing in with GNAP through gnap-caep-risc.</footer>" + script + "</body></html>";
    }

    private static String esc(String value) {
        return String.valueOf(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static Session session(HttpExchange exchange) {
        Map<String, Object> opened = Json.map(unseal(cookie(exchange, SESSION_COOKIE)));
        if (opened == null) return null;
        return SESSIONS.get(String.valueOf(opened.get("id")));
    }

    private static String cookie(HttpExchange exchange, String name) {
        List<String> headers = exchange.getRequestHeaders().get("Cookie");
        if (headers == null) return "";
        for (String header : headers) {
            for (String part : header.split(";")) {
                String item = part.trim();
                if (item.startsWith(name + "=")) return item.substring(name.length() + 1);
            }
        }
        return "";
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new LinkedHashMap<>();
        if (raw == null || raw.isBlank()) return out;
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String key = URLDecoder.decode(eq < 0 ? part : part.substring(0, eq), StandardCharsets.UTF_8);
            String value = URLDecoder.decode(eq < 0 ? "" : part.substring(eq + 1), StandardCharsets.UTF_8);
            out.put(key, value);
        }
        return out;
    }

    private static String seal(Object payload) throws Exception {
        String raw = Json.b64url(Json.dumps(payload).getBytes(StandardCharsets.UTF_8));
        return raw + "." + mac(raw);
    }

    private static Object unseal(String token) {
        if (token == null || !token.contains(".")) return null;
        int dot = token.lastIndexOf('.');
        String raw = token.substring(0, dot);
        String got = token.substring(dot + 1);
        try {
            if (!MessageDigest.isEqual(mac(raw).getBytes(StandardCharsets.UTF_8), got.getBytes(StandardCharsets.UTF_8))) return null;
            return Json.parse(new String(Base64.getUrlDecoder().decode(pad(raw)), StandardCharsets.UTF_8));
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    private static String mac(String raw) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET, "HmacSHA256"));
        byte[] digest = mac.doFinal(raw.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format("%02x", b));
        return out.toString();
    }

    private static String pad(String value) {
        return value + "=".repeat((4 - value.length() % 4) % 4);
    }

    private static byte[] secret() {
        String env = System.getenv("SESSION_SECRET");
        if (env != null && !env.isBlank()) return env.getBytes(StandardCharsets.UTF_8);
        return random(32);
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    record Session(Subject.Person person, GnapClient.Grant grant, String flow) {}
}
