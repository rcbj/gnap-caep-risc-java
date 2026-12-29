// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.pep.Pep;

import com.iyasec.gnap.ssf.Events;
import com.iyasec.gnap.ssf.SignalsReceiver;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;

/**
 * Server-side GNAP client. The private key stays in this process. Tokens are key-bound.
 * Call {@link #fromFile}, {@link #requestGrant}, then {@link #finishRedirect}.
 *
 * <p>Thread safety: one instance is shared by every request thread. Grants in
 * progress, the finishes already used and the revoked continuations are kept
 * under locks; an interaction finish is claimed atomically before the
 * continuation request, so it is continued once however many threads present
 * it. The discovery document, the subject formats, the issuer's keys and the
 * instance identifier are published immutably through volatile fields, and each
 * is fetched once by a single flight. A {@link Grant} is a value held by one
 * session; rotating it returns a new one, and concurrent rotations of one grant
 * are one request whose result every caller gets.
 *
 * <p>State kept here (docs/token-cache.md): each grant in progress is sealed
 * with AES-256-GCM under a random key generated with this instance and held
 * only in its memory, in a slot that is a keyed hash of its id. The finishes
 * already used and the continuations revoked are kept as keyed hashes only.
 * Grants themselves are returned to the application, which keeps them.
 */
public final class GnapClient {
    private static final Set<String> FRONT = Set.of("access_token", "id_token", "token", "value", "continue", "refresh_token");
    /** How many revoked continuation URIs {@link #decideGrant} remembers. */
    private static final int REVOKED_REMEMBERED = 10_000;
    private final Config.Resolved config;
    /** Seals {@link #pending} and keys every map here; random, in memory only. */
    private final CacheKeyProvider cacheKeys = CacheKeyProvider.random();
    /**
     * Slots ({@link CacheSeal#slot}) of revoked continuation URIs. Guarded by
     * itself. Insertion order is the eviction order.
     */
    private final Set<String> revoked = new LinkedHashSet<>();
    /** Rotations in flight, by a slot of the manage URI and token: one per grant. */
    private final ConcurrentHashMap<String, CompletableFuture<Grant>> rotating = new ConcurrentHashMap<>();
    /** Unmodifiable once published; {@link #discoverLock} makes the fetch a single flight. */
    private volatile Map<String, Object> metadata;
    private volatile String instanceId;
    /** Unmodifiable lists, replaced (never changed) by {@link #discover}. */
    private volatile List<String> subIdFormats;
    private volatile List<String> assertionFormats;
    /** Unmodifiable once published; {@link #jwksLock} makes the fetch a single flight. */
    private volatile List<Map<String, Object>> jwks;
    private final Object discoverLock = new Object();
    private final Object jwksLock = new Object();
    /**
     * Grants in progress, by the slot of their id, each sealed. Guarded by
     * itself, as is {@link #used} (slots of the finish hashes already used):
     * one lock for both. Insertion order is creation order.
     */
    private final Map<String, Held> pending = new LinkedHashMap<>();
    private final Map<String, Boolean> used = new LinkedHashMap<>();
    static final String PENDING = "gnap-pending";
    static final String PENDING_SUBJECT = "gnap-pending-subject";
    static final String USED = "gnap-used";
    static final String REVOKED = "gnap-revoked";
    static final String ROTATE = "gnap-rotate";
    static final String PENDING_EMAIL = "gnap-pending-email";

    /**
     * One sealed grant in progress. {@code subject} and {@code email} are the
     * slots of the subject it asked for and of the email address its
     * {@code user} named (each or both null), so a Shared Signals event finds
     * it without opening every entry. {@code view} is the {@link Pending} the
     * application was given, held until the grant finishes so that its
     * {@code context} is there whenever the application set it; the finish
     * reads nothing else from it.
     */
    private record Held(String envelope, String subject, String email, Pending view) {
        @Override
        public String toString() {
            return "Held[<sealed>]";
        }
    }

    private GnapClient(Config.Resolved config) {
        this.config = config;
        this.subIdFormats = List.copyOf(config.subIdFormats);
        this.assertionFormats = List.copyOf(config.assertionFormats);
    }

    public static GnapClient fromFile(String path) {
        return create(Config.readFile(path));
    }

    public static GnapClient create(Config.Resolved config) {
        GnapClient client = new GnapClient(config);
        client.startPep();
        return client;
    }

    public static Config.Resolved resolve(Object raw, Path baseDir) {
        return Config.resolve(raw, baseDir);
    }

    public Config.Resolved config() { return config; }
    public Keys.ClientKey key() { return config.key; }
    public String instanceId() { return instanceId; }

    /** The embedded PEP, when the configuration has a {@code pep} section. */
    public Pep pep() { return config.pep; }

    public Map<String, Object> tls() {
        Map<String, Object> out = new LinkedHashMap<>();
        if (config.tlsCa != null) out.put("ca", config.tlsCa);
        if ("mtls".equals(config.key.proof) && (config.key.tlsChainPem != null || config.key.certificatePem != null)) {
            out.put("cert", config.key.tlsChainPem != null ? config.key.tlsChainPem : config.key.certificatePem);
            out.put("key", config.key.privatePem());
        }
        return out;
    }

    public Map<String, Object> discover() {
        Map<String, Object> known = metadata;
        if (known != null) return known;
        synchronized (discoverLock) {
            known = metadata;
            if (known != null) return known;
            return discoverNow();
        }
    }

    private Map<String, Object> discoverNow() {
        Map<String, Object> found = Discovery.discoverGrantServer(config.grantEndpoint, tls());
        List<String> proofs = stringList(found.get("key_proofs_supported"));
        if (proofs != null && !proofs.contains(config.key.proof)) {
            throw new GnapError("discovery", "the grant server does not accept the " + config.key.proof + " key proof");
        }
        List<String> finishes = stringList(found.get("interaction_finish_methods_supported"));
        if (finishes != null && config.finishUri != null && !finishes.contains(config.finishMethod)) {
            throw new GnapError("discovery", "the grant server does not accept a " + config.finishMethod + " interaction finish");
        }
        List<String> sub = stringList(found.get("sub_id_formats_supported"));
        if (sub != null) subIdFormats = subIdFormats.stream().filter(sub::contains).toList();
        List<String> assertions = stringList(found.get("assertion_formats_supported"));
        if (assertions != null) assertionFormats = assertionFormats.stream().filter(assertions::contains).toList();
        Map<String, Object> published = Collections.unmodifiableMap(new LinkedHashMap<>(found));
        metadata = published;
        return published;
    }

    public GrantResult requestGrant() {
        return requestGrant(null, null, null, true);
    }

    public GrantResult requestGrant(List<Object> access, Object user, String expectedSub, boolean subject) {
        discover();
        List<Object> rights = access == null ? config.access : access;
        if (rights == null || rights.isEmpty()) throw new GnapError("config", "access is required");
        byte[] nonce = new byte[24];
        new SecureRandom().nextBytes(nonce);
        String clientNonce = Json.b64url(nonce);
        Arrays.fill(nonce, (byte) 0);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", Json.obj("access", rights));
        body.put("client", clientMember());
        if (config.finishUri != null) {
            body.put("interact", Json.obj(
                    "start", config.interactionStart,
                    "finish", Json.obj("method", config.finishMethod, "uri", config.finishUri, "nonce", clientNonce)));
        }
        List<String> subFormats = subIdFormats;
        List<String> assertionKinds = assertionFormats;
        if (subject && (!subFormats.isEmpty() || !assertionKinds.isEmpty())) {
            Map<String, Object> subjectBody = new LinkedHashMap<>();
            if (!subFormats.isEmpty()) subjectBody.put("sub_id_formats", new ArrayList<>(subFormats));
            if (!assertionKinds.isEmpty()) subjectBody.put("assertion_formats", new ArrayList<>(assertionKinds));
            body.put("subject", subjectBody);
        }
        if (user != null) body.put("user", user);
        Object answer = signedJson("POST", config.grantEndpoint, body, null);
        rememberInstance(answer);
        Map<String, Object> doc = Json.map(answer);
        if (doc != null && doc.get("interact") != null) {
            String redirect = redirect(doc);
            Pending held = rememberPending(doc, clientNonce, expectedSub, emailOf(user));
            return new GrantResult(redirect, held, null);
        }
        if (hasToken(answer)) {
            Grant grant = grantFrom(answer, null);
            expect(grant, expectedSub);
            return new GrantResult(null, null, grant);
        }
        throw new GnapError("protocol", "the grant response has neither an interaction nor an access token");
    }

    /**
     * A grant for this client acting on its own behalf (RFC 9635 section 1.6.3):
     * no interaction, no subject and no user. A Shared Signals receiver
     * authenticates with one, never with a person's grant. The authorization
     * server must issue it directly; an answer that asks for an interaction is
     * refused.
     */
    public Grant requestClientGrant(List<Object> access) {
        discover();
        List<Object> rights = access == null ? config.access : access;
        if (rights == null || rights.isEmpty()) throw new GnapError("config", "access is required");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", Json.obj("access", rights));
        body.put("client", clientMember());
        Object answer = signedJson("POST", config.grantEndpoint, body, null);
        rememberInstance(answer);
        if (!hasToken(answer)) {
            throw new GnapError("protocol", "the authorization server did not issue a client grant without interaction");
        }
        return grantFrom(answer, null);
    }

    public Finished finishRedirect(Object query, Collection<String> allowedIds) {
        List<String[]> pairs = params(query);
        Map<String, List<String>> names = new LinkedHashMap<>();
        for (String[] pair : pairs) names.computeIfAbsent(pair[0], key -> new ArrayList<>()).add(pair[1]);
        List<String> injected = new ArrayList<>();
        for (String name : FRONT) if (names.containsKey(name)) injected.add(name);
        if (!injected.isEmpty()) {
            throw new GnapError("validation", "the finish redirect carries " + String.join(", ", injected) + "; GNAP does not send tokens through the browser");
        }
        for (Map.Entry<String, List<String>> entry : names.entrySet()) {
            if (entry.getValue().size() > 1) throw new GnapError("validation", "the finish redirect repeats \"" + entry.getKey() + "\"");
        }
        String digest = first(names, "hash");
        String interactRef = first(names, "interact_ref");
        if (digest == null || interactRef == null) {
            String error = first(names, "error");
            if (error != null) {
                String description = first(names, "error_description");
                throw new GnapError("protocol", description != null ? description : error, null, error, null);
            }
            throw new GnapError("validation", "the finish redirect has no hash or interact_ref");
        }
        return finish(match(digest, interactRef, allowedIds), interactRef, digest);
    }

    public Finished finishPush(Object body) {
        Map<String, Object> doc = Json.map(body);
        if (doc == null) throw new GnapError("validation", "a push finish is a JSON object");
        if (!(doc.get("hash") instanceof String digest) || !(doc.get("interact_ref") instanceof String interactRef)) {
            if (doc.get("error") instanceof String error) throw new GnapError("protocol", error, null, error, null);
            throw new GnapError("validation", "a push finish needs hash and interact_ref");
        }
        return finish(match(digest, interactRef, null), interactRef, digest);
    }

    public Map<String, String> authorizationHeaders(Grant grant, String method, String url, String body) {
        return proofHeaders(method, url, body, grant.accessToken, null);
    }

    public Http.Answer call(Grant grant, String url, String method, String body) {
        Map<String, String> proof = authorizationHeaders(grant, method, url, body);
        return Http.send(url, method, proof, body, tls(), "protocol");
    }

    /**
     * Rotates the access token (RFC 9635 section 6.1). Concurrent calls for
     * one grant (the same manage URI and token) are one request: the first
     * caller sends it and every other caller waits for its result, so a
     * token is never presented for rotation twice. A grant revoked while its
     * rotation ran is not handed back.
     */
    public Grant rotate(Grant grant) {
        if (grant.manage == null) throw new GnapError("protocol", "this access token has no manage URI");
        String key = CacheSeal.slot(cacheKeys, ROTATE, grant.manage.uri + "\n" + grant.manage.accessToken);
        CompletableFuture<Grant> mine = new CompletableFuture<>();
        CompletableFuture<Grant> running = rotating.putIfAbsent(key, mine);
        if (running != null) return joinRotation(running);
        try {
            Grant next = rotateNow(grant);
            mine.complete(next);
            return next;
        } catch (RuntimeException err) {
            mine.completeExceptionally(err);
            throw err;
        } finally {
            rotating.remove(key, mine);
        }
    }

    private Grant rotateNow(Grant grant) {
        checkSameOrigin(grant.manage.uri, "manage.uri");
        Object answer = signedJson("POST", grant.manage.uri, null, grant.manage.accessToken);
        if (!hasToken(answer)) throw new GnapError("protocol", "the rotation returned no access token");
        Grant next = grantFrom(answer, grant);
        if (!grant.bearer && next.bearer) throw new GnapError("validation", "rotating a key-bound token returned a bearer token");
        if (next.continuation != null && isRevoked(next.continuation.uri)) {
            throw new GnapError("validation", "the grant was revoked while its access token was rotated");
        }
        return next;
    }

    private static Grant joinRotation(CompletableFuture<Grant> running) {
        try {
            return running.get();
        } catch (ExecutionException err) {
            Caught.error(err);
            Throwable cause = err.getCause();
            if (cause instanceof RuntimeException runtime) throw runtime;
            if (cause instanceof Error error) throw error;
            throw new GnapError("protocol", "the rotation failed", cause);
        } catch (InterruptedException err) {
            Caught.error(err);
            Thread.currentThread().interrupt();
            throw new GnapError("protocol", "interrupted while waiting for a rotation", err);
        }
    }

    public void revoke(Grant grant) {
        if (grant.continuation == null) throw new GnapError("protocol", "this grant has no continuation, so it cannot be revoked");
        checkSameOrigin(grant.continuation.uri, "continue.uri");
        signedJson("DELETE", grant.continuation.uri, null, grant.continuation.accessToken);
        rememberRevoked(grant.continuation.uri);
    }

    /**
     * Decides one access for the person a grant named. With no {@code pep}
     * section the answer is unavailable: nothing here permits by default.
     * This does not throw.
     */
    public Decision decide(Subject.Person person, Access access) {
        if (person == null) return EmbeddedPep.deny("the grant names no subject");
        if (config.pep == null) return EmbeddedPep.unavailable("no pep section is configured");
        try {
            return config.pep.decide(EmbeddedPep.subjectFor(person), access);
        } catch (RuntimeException err) {
            Caught.error(err);
            String why = err.getMessage();
            return EmbeddedPep.unavailable(why == null || why.isBlank() ? "the PEP could not decide" : why);
        }
    }

    /**
     * {@link #decide} for a grant's subject. A grant that has ended is denied
     * without asking: no subject, one this client revoked, or one whose
     * access token has expired. This does not throw.
     */
    public Decision decideGrant(Grant grant, Access access) {
        if (grant == null || grant.subject == null) return EmbeddedPep.deny("the grant names no subject");
        if (grant.continuation != null && isRevoked(grant.continuation.uri)) {
            return EmbeddedPep.deny("the grant was revoked");
        }
        if (grant.expiresAt != null && grant.expiresAt <= System.currentTimeMillis()) {
            return EmbeddedPep.deny("the grant's access token has expired");
        }
        return decide(grant.subject, access);
    }

    /** Records a continuation URI {@link #decideGrant} treats as revoked. Tests call this without HTTP. */
    void rememberRevoked(String uri) {
        if (uri == null || uri.isEmpty()) return;
        String slot = CacheSeal.slot(cacheKeys, REVOKED, uri);
        synchronized (revoked) {
            // Recording one again makes it the newest, as appending to a queue did.
            revoked.remove(slot);
            revoked.add(slot);
            if (revoked.size() > REVOKED_REMEMBERED) {
                var oldest = revoked.iterator();
                oldest.next();
                oldest.remove();
            }
        }
    }

    boolean isRevoked(String uri) {
        if (uri == null) return false;
        String slot = CacheSeal.slot(cacheKeys, REVOKED, uri);
        synchronized (revoked) {
            return revoked.contains(slot);
        }
    }

    /**
     * Forgets every grant in progress that asked for this subject, so an
     * approval that finishes after the subject's sessions were revoked, its
     * account disabled or its credentials changed is refused ("matches no
     * grant in progress"). {@link #attach} calls it for each such Shared
     * Signals event. Returns how many it forgot.
     */
    public int forgetPendingOf(String subject) {
        if (subject == null || subject.isEmpty()) return 0;
        String slot = CacheSeal.slot(cacheKeys, PENDING_SUBJECT, subject);
        synchronized (pending) {
            int before = pending.size();
            pending.values().removeIf(held -> slot.equals(held.subject()));
            return before - pending.size();
        }
    }

    /**
     * {@link #forgetPendingOf} for a subject named by email address: forgets
     * every grant in progress whose {@code user} named that address (an
     * {@code email} subject identifier), compared without case.
     */
    public int forgetPendingOfEmail(String email) {
        if (email == null || email.isEmpty()) return 0;
        String slot = CacheSeal.slot(cacheKeys, PENDING_EMAIL, email.toLowerCase(java.util.Locale.ROOT));
        synchronized (pending) {
            int before = pending.size();
            pending.values().removeIf(held -> slot.equals(held.email()));
            return before - pending.size();
        }
    }

    /** The address of the first {@code email} subject identifier in a {@code user} member, or null. */
    private static String emailOf(Object user) {
        Map<String, Object> doc = Json.map(user);
        List<Object> ids = doc == null ? null : Json.list(doc.get("sub_ids"));
        if (ids == null) return null;
        for (Object id : ids) {
            Map<String, Object> one = Json.map(id);
            if (one != null && "email".equals(one.get("format")) && one.get("email") instanceof String email && !email.isBlank()) {
                return email;
            }
        }
        return null;
    }

    /**
     * Has a Shared Signals receiver the application configured also end this
     * client's grants in progress: each event in {@link Events#CACHE_REVOKING}
     * that names a subject forgets the grants in progress that asked for it
     * ({@link #forgetPendingOf}). The receiver's own work (ending the tracked
     * sessions on its {@code endOn} events, {@code onEndSessions}, Remove
     * Subject) is unchanged. Call
     * before {@link SignalsReceiver#start}. Without a receiver nothing changes.
     */
    public void attach(SignalsReceiver receiver) {
        if (receiver == null) return;
        for (String type : Events.CACHE_REVOKING) {
            receiver.on(type, event -> {
                if (event.subject == null) return;
                forgetPendingOf(event.subject.get("person"));
                forgetPendingOfEmail(event.subject.get("email"));
            });
        }
    }

    private void startPep() {
        if (config.pep == null) return;
        EmbeddedPep.start(config.pep);
    }

    public Grant ensureFresh(Grant grant, Long now) {
        long clock = now == null ? System.currentTimeMillis() : now;
        if (grant.expiresAt == null || grant.expiresAt - clock > 60_000L) return grant;
        return rotate(grant);
    }

    private Object clientMember() {
        if (config.useInstanceId && instanceId != null) return instanceId;
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("key", Keys.publicKeyObject(config.key));
        if (config.display != null) member.put("display", config.display);
        if (config.classId != null) member.put("class_id", config.classId);
        return member;
    }

    private void rememberInstance(Object answer) {
        Map<String, Object> doc = Json.map(answer);
        if (!config.useInstanceId || doc == null) return;
        if (doc.get("instance_id") instanceof String id && !id.isBlank()) instanceId = id;
    }

    private String redirect(Map<String, Object> answer) {
        Map<String, Object> interact = Json.map(answer.get("interact"));
        Object redirect = interact == null ? null : interact.get("redirect");
        if (!(redirect instanceof String url)) throw new GnapError("protocol", "the interaction is not a redirect");
        URI parts;
        try {
            parts = URI.create(url);
            if (parts.getScheme() == null || parts.getHost() == null) throw new IllegalArgumentException(url);
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("protocol", "interact.redirect is not a URL: " + url, err);
        }
        if (!"https".equals(parts.getScheme()) && !("http".equals(parts.getScheme()) && (config.allowInsecure || Urls.isLoopback(url)))) {
            throw new GnapError("validation", "interact.redirect must use https: " + url);
        }
        return url;
    }

    private Pending rememberPending(Map<String, Object> answer, String clientNonce, String expectedSub, String email) {
        Map<String, Object> interact = Json.map(answer.get("interact"));
        Object finish = interact == null ? null : interact.get("finish");
        if (!(finish instanceof String serverNonce) || serverNonce.isBlank()) {
            throw new GnapError("protocol", "the grant response has no interaction finish nonce");
        }
        Continuation cont = continuation(answer.get("continue"), "continue");
        // The id the application keeps (in a cookie or a URL) is an
        // independent random value. The finish nonces are inputs of the
        // interaction hash: they are kept only in the sealed entry and are
        // never on the Pending handed out.
        byte[] idBytes = new byte[32];
        new SecureRandom().nextBytes(idBytes);
        Pending held = new Pending();
        held.id = Json.b64url(idBytes);
        Arrays.fill(idBytes, (byte) 0);
        held.continuation = cont;
        held.continueNotBefore = System.currentTimeMillis() + (long) ((cont.wait == null ? 0 : cont.wait) * 1000);
        held.grantEndpoint = config.grantEndpoint;
        held.createdAt = System.currentTimeMillis();
        held.instanceId = instanceId;
        held.expectedSub = expectedSub;
        String slot = CacheSeal.slot(cacheKeys, PENDING, held.id);
        Held sealed = new Held(sealPending(slot, held, clientNonce, serverNonce),
                expectedSub == null ? null : CacheSeal.slot(cacheKeys, PENDING_SUBJECT, expectedSub),
                email == null ? null : CacheSeal.slot(cacheKeys, PENDING_EMAIL, email.toLowerCase(java.util.Locale.ROOT)),
                held);
        synchronized (pending) {
            sweep();
            pending.put(slot, sealed);
        }
        return held;
    }

    /** How long a grant in progress is kept: {@code transactionTtlSec}, capped by the absolute lifetime. */
    private long pendingTtlMs() {
        long ttl = config.transactionTtlSec * 1000;
        long absolute = config.tokenCache.absoluteSec * 1000;
        return absolute > 0 ? Math.min(ttl, absolute) : ttl;
    }

    private String sealPending(String slot, Pending item, String clientNonce, String serverNonce) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("id", item.id);
        doc.put("clientNonce", clientNonce);
        doc.put("serverNonce", serverNonce);
        doc.put("continueUri", item.continuation.uri);
        doc.put("continueToken", item.continuation.accessToken);
        if (item.continuation.wait != null) doc.put("continueWait", item.continuation.wait);
        doc.put("continueNotBefore", item.continueNotBefore);
        doc.put("grantEndpoint", item.grantEndpoint);
        doc.put("createdAt", item.createdAt);
        doc.put("lastUsedAt", item.createdAt);
        if (item.instanceId != null) doc.put("instanceId", item.instanceId);
        if (item.expectedSub != null) doc.put("expectedSub", item.expectedSub);
        byte[] plain = Json.dumps(doc).getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(cacheKeys, PENDING, slot, plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** A grant in progress opened, or why not. */
    private record OpenedPending(CacheSeal.Status status, Pending item) {}

    private static final OpenedPending INVALID_PENDING = new OpenedPending(CacheSeal.Status.INVALID, null);

    /**
     * The grant in progress a sealed entry holds. INVALID (a changed byte, a
     * malformed entry) is deleted by the caller; MISSING_KEY is kept. This
     * instance's own random key is always there, so the second does not
     * happen today; it is handled the same way as everywhere else.
     */
    private OpenedPending openPending(String slot, Held held) {
        CacheSeal.Opened opened = CacheSeal.read(cacheKeys, PENDING, slot, held.envelope());
        if (opened.status() != CacheSeal.Status.OPENED) return new OpenedPending(opened.status(), null);
        byte[] plain = opened.plaintext();
        Map<String, Object> doc;
        try {
            doc = Json.map(Json.parse(new String(plain, StandardCharsets.UTF_8)));
        } catch (RuntimeException err) {
            Caught.warn(err);
            return INVALID_PENDING;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
        if (doc == null) return INVALID_PENDING;
        Pending item = new Pending();
        item.id = Json.text(doc.get("id"));
        item.clientNonce = Json.text(doc.get("clientNonce"));
        item.serverNonce = Json.text(doc.get("serverNonce"));
        item.continuation = new Continuation(Json.text(doc.get("continueUri")), Json.text(doc.get("continueToken")),
                doc.get("continueWait") instanceof Number number ? number.doubleValue() : null);
        item.continueNotBefore = doc.get("continueNotBefore") instanceof Number number ? number.longValue() : 0L;
        item.grantEndpoint = Json.text(doc.get("grantEndpoint"));
        item.createdAt = doc.get("createdAt") instanceof Number number ? number.longValue() : 0L;
        item.instanceId = Json.text(doc.get("instanceId"));
        item.expectedSub = Json.text(doc.get("expectedSub"));
        item.context = held.view().context;
        return new OpenedPending(CacheSeal.Status.OPENED, item);
    }

    /**
     * Finds the grant in progress a finish belongs to and CLAIMS it. The
     * candidates are opened and their hashes compared OUTSIDE the lock; the
     * claim (the "already used" check, the record of the use and the removal
     * of that very entry) is one step under the lock, taken before the
     * continuation request, so only one caller ever continues a grant.
     *
     * <p>With {@code allowedIds} (the redirect finish) the candidates are
     * found by their slots, in constant time. A push finish carries only the
     * hash and the interaction reference, and the hash is over the grant's
     * secret nonces and that reference, which is not known until the finish
     * arrives, so no index can name the grant in advance: every grant in
     * progress (at most 1,000) is a candidate.
     */
    private Pending match(String digest, String interactRef, Collection<String> allowedIds) {
        String usedSlot = CacheSeal.slot(cacheKeys, USED, digest);
        List<Map.Entry<String, Held>> candidates = new ArrayList<>();
        synchronized (pending) {
            if (used.containsKey(usedSlot)) throw new GnapError("validation", "this interaction finish was already used");
            if (allowedIds == null) {
                for (Map.Entry<String, Held> entry : pending.entrySet()) candidates.add(Map.entry(entry.getKey(), entry.getValue()));
            } else {
                for (String id : allowedIds) {
                    if (id == null) continue;
                    String slot = CacheSeal.slot(cacheKeys, PENDING, id);
                    Held held = pending.get(slot);
                    if (held != null) candidates.add(Map.entry(slot, held));
                }
            }
        }
        for (Map.Entry<String, Held> candidate : candidates) {
            OpenedPending opened = openPending(candidate.getKey(), candidate.getValue());
            if (opened.status() == CacheSeal.Status.INVALID) {
                // An entry that does not open under the key it was sealed with is no grant in progress.
                synchronized (pending) {
                    pending.remove(candidate.getKey(), candidate.getValue());
                }
                continue;
            }
            if (opened.status() != CacheSeal.Status.OPENED) continue;
            Pending item = opened.item();
            String expected = Hashes.interactionHash(item.clientNonce, item.serverNonce, interactRef, item.grantEndpoint);
            if (!Hashes.hashEqual(digest, expected)) continue;
            synchronized (pending) {
                if (used.containsKey(usedSlot)) throw new GnapError("validation", "this interaction finish was already used");
                if (!pending.remove(candidate.getKey(), candidate.getValue())) {
                    // Claimed by another caller between the scan and here, or forgotten.
                    throw new GnapError("validation", "this interaction finish was already used");
                }
                if (System.currentTimeMillis() - item.createdAt > pendingTtlMs()) {
                    throw new GnapError("validation", "the approval took too long; start again");
                }
                used.put(usedSlot, Boolean.TRUE);
                if (used.size() > 1000) used.remove(used.keySet().iterator().next());
                return item;
            }
        }
        throw new GnapError("validation", allowedIds != null
                ? "this finish is not a sign-in this browser started"
                : "the interaction hash matches no grant in progress");
    }

    private Finished finish(Pending item, String interactRef, String digest) {
        long due = item.continueNotBefore - System.currentTimeMillis();
        if (due > 0) {
            try {
                Thread.sleep(Math.min(due, config.maxWaitSec * 1000));
            } catch (InterruptedException err) {
                Caught.error(err);
                Thread.currentThread().interrupt();
                throw new GnapError("protocol", "interrupted while waiting to continue", err);
            }
        }
        Object answer;
        try {
            answer = cont(item.continuation, Json.obj("interact_ref", interactRef));
        } catch (GnapError err) {
            err.context = item.context;
            throw err;
        }
        if (!hasToken(answer)) {
            GnapError err = new GnapError("protocol", "the resource owner did not approve the grant", null, "user_denied", null);
            err.context = item.context;
            throw err;
        }
        try {
            Grant grant = grantFrom(answer, null);
            if (grant.continuation == null) grant.continuation = item.continuation;
            expect(grant, item.expectedSub);
            return new Finished(grant);
        } catch (GnapError err) {
            err.context = item.context;
            throw err;
        }
    }

    private Object cont(Continuation current, Map<String, Object> body) {
        Continuation cursor = current;
        double waited = 0;
        int immediate = 0;
        while (true) {
            try {
                return signedJson("POST", cursor.uri, body, cursor.accessToken);
            } catch (GnapError err) {
                if (!"too_fast".equals(err.gnapError)) throw err;
                if (err.continuation != null) {
                    checkSameOrigin(err.continuation.uri, "continue.uri");
                    cursor = new Continuation(err.continuation.uri, err.continuation.accessToken, err.continuation.wait);
                }
                double wait = Math.max(0, cursor.wait == null ? 0 : cursor.wait);
                if (wait == 0) {
                    immediate += 1;
                    if (immediate > 2) throw err;
                    continue;
                }
                if (waited + wait > config.maxWaitSec) throw err;
                try {
                    Thread.sleep((long) (wait * 1000));
                } catch (InterruptedException interrupted) {
                    Caught.error(interrupted);
                    Thread.currentThread().interrupt();
                    throw err;
                }
                waited += wait;
            }
        }
    }

    private Object signedJson(String method, String url, Object body, String token) {
        checkSameOrigin(url, "the request URL");
        String text = body == null ? null : Json.dumps(body);
        Map<String, String> extra = text == null ? null : Map.of("content-type", "application/json");
        Map<String, String> headers = proofHeaders(method, url, text, token, extra);
        headers.put("accept", "application/json");
        return read(Http.send(url, method, headers, text, tls(), "protocol"));
    }

    private Map<String, String> proofHeaders(String method, String url, String body, String token, Map<String, String> extra) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (extra != null) headers.putAll(extra);
        if (token != null) headers.put("authorization", "GNAP " + token);
        if ("httpsig".equals(config.key.proof)) headers.putAll(HttpSig.sign(config.key, method, url, headers, body));
        else if ("jwsd".equals(config.key.proof)) headers.put("detached-jws", Jwsd.detached(config.key, method, url, body, token));
        return headers;
    }

    private Object read(Http.Answer answer) {
        if (answer.status == 204 || answer.body == null || answer.body.isEmpty()) {
            if (answer.status >= 400) throw new GnapError("protocol", "the authorization server answered " + answer.status);
            return null;
        }
        Object parsed;
        try {
            parsed = Json.parse(answer.body);
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("protocol", "the authorization server answered " + answer.status + " with a body that is not JSON", err);
        }
        if (answer.status >= 200 && answer.status < 300) return parsed;
        Map<String, Object> doc = Json.map(parsed);
        if (doc == null) doc = Map.of();
        String code = doc.get("error") instanceof String text ? text : null;
        GnapError.Continuation continuation = null;
        Map<String, Object> raw = Json.map(doc.get("continue"));
        if (raw != null && raw.get("uri") instanceof String uri) {
            Map<String, Object> token = Json.map(raw.get("access_token"));
            if (token != null && token.get("value") instanceof String value) {
                continuation = new GnapError.Continuation(uri, value, raw.get("wait") instanceof Number number ? number.doubleValue() : null);
            }
        }
        String description = doc.get("error_description") instanceof String text && !text.isBlank() ? text : null;
        throw new GnapError("protocol", description != null ? description : code != null ? code : "the authorization server answered " + answer.status, null, code, continuation);
    }

    private boolean hasToken(Object answer) {
        Map<String, Object> doc = Json.map(answer);
        return doc != null && doc.get("access_token") != null;
    }

    private Grant grantFrom(Object answer, Grant previous) {
        Map<String, Object> doc = Json.map(answer);
        if (doc == null) doc = Map.of();
        Object tokenRaw = doc.get("access_token");
        if (tokenRaw instanceof List<?> list) tokenRaw = list.isEmpty() ? null : list.get(0);
        Map<String, Object> token = Json.map(tokenRaw);
        if (token == null) throw new GnapError("protocol", "the access token is not an object");
        if (!(token.get("value") instanceof String value) || value.isBlank()) throw new GnapError("protocol", "the access token has no value");
        List<String> flags = new ArrayList<>();
        if (token.get("flags") instanceof List<?> list) for (Object item : list) flags.add(String.valueOf(item));
        boolean bearer = flags.contains("bearer");
        if (bearer && config.requireBoundTokens) {
            throw new GnapError("validation", "the authorization server issued a bearer token, and this client requires a key-bound one");
        }
        rememberInstance(answer);
        Continuation manage = null;
        if (token.get("manage") instanceof Map<?, ?> rawMap) {
            @SuppressWarnings("unchecked")
            Map<String, Object> raw = (Map<String, Object>) rawMap;
            Map<String, Object> manageToken = Json.map(raw.get("access_token"));
            if (!(raw.get("uri") instanceof String uri) || manageToken == null || !(manageToken.get("value") instanceof String manageValue)) {
                throw new GnapError("protocol", "the access token manage object is not usable");
            }
            checkSameOrigin(uri, "manage.uri");
            manage = new Continuation(uri, manageValue, null);
        } else if (previous != null) manage = previous.manage;
        Continuation cont;
        if (doc.get("continue") != null) cont = continuation(doc.get("continue"), "continue");
        else if (previous != null) cont = previous.continuation;
        else cont = null;
        List<String> audiences = new ArrayList<>();
        if (instanceId != null) audiences.add(instanceId);
        if (config.application != null) audiences.add(config.application);
        Subject.Person subject = null;
        if (doc.get("subject") != null) {
            subject = Subject.personFrom(doc.get("subject"), new Subject.Check(config.idTokenIssuer, audiences, config.clockToleranceSec, this::idTokenKeys));
        } else if (previous != null) subject = previous.subject;
        Long expiresIn = token.get("expires_in") instanceof Number number ? number.longValue() : null;
        Long expiresAt = expiresIn == null ? null : System.currentTimeMillis() + expiresIn * 1000;
        Grant grant = new Grant();
        grant.accessToken = value;
        grant.bearer = bearer;
        grant.access = token.get("access");
        grant.expiresIn = expiresIn;
        grant.expiresAt = expiresAt;
        grant.manage = manage;
        grant.continuation = cont;
        grant.instanceId = instanceId;
        grant.subject = subject;
        grant.grantId = grantId(cont == null ? null : cont.uri);
        return grant;
    }

    private void expect(Grant grant, String expectedSub) {
        if (expectedSub != null && grant.subject != null && !expectedSub.equals(grant.subject.sub)) {
            throw new GnapError("validation", "the grant was approved by somebody other than the account that was asked for");
        }
    }

    private Continuation continuation(Object raw, String what) {
        Map<String, Object> doc = Json.map(raw);
        if (doc == null) throw new GnapError("protocol", "the response has no " + what + " object");
        Map<String, Object> token = Json.map(doc.get("access_token"));
        if (!(doc.get("uri") instanceof String uri) || token == null || !(token.get("value") instanceof String value)) {
            throw new GnapError("protocol", "the response has no usable " + what + " object");
        }
        checkSameOrigin(uri, what + ".uri");
        if (doc.containsKey("wait") && doc.get("wait") != null && (!(doc.get("wait") instanceof Number number) || number.doubleValue() < 0)) {
            throw new GnapError("protocol", what + ".wait is not a number of seconds");
        }
        return new Continuation(uri, value, doc.get("wait") instanceof Number number ? number.doubleValue() : null);
    }

    private void checkSameOrigin(String uri, String what) {
        URI parts;
        try {
            parts = URI.create(uri);
            if (parts.getScheme() == null || parts.getHost() == null || (!"https".equals(parts.getScheme()) && !"http".equals(parts.getScheme()))) {
                throw new IllegalArgumentException(uri);
            }
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("validation", what + " is not a URL: " + uri, err);
        }
        if (!"https".equals(parts.getScheme()) && !config.allowInsecure) {
            throw new GnapError("validation", what + " must use https: " + uri);
        }
        if (!Urls.origin(uri).equals(Urls.origin(config.grantEndpoint))) {
            throw new GnapError("validation", what + " " + uri + " is not on the grant endpoint's origin");
        }
    }

    private List<Map<String, Object>> idTokenKeys() {
        List<Map<String, Object>> known = jwks;
        if (known != null) return known;
        synchronized (jwksLock) {
            known = jwks;
            if (known != null) return known;
            return fetchIdTokenKeys();
        }
    }

    private List<Map<String, Object>> fetchIdTokenKeys() {
        Map<String, Object> metadata = Discovery.discoverOpenId(config.idTokenIssuer, tls());
        Http.Answer answer = Http.send(String.valueOf(metadata.get("jwks_uri")), "GET", Map.of("accept", "application/json"), null, tls(), "discovery");
        Object parsed;
        try {
            parsed = Json.parse(answer.body);
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("discovery", "the issuer JWKS is not JSON", err);
        }
        Map<String, Object> doc = Json.map(parsed);
        List<Object> keys = doc == null ? null : Json.list(doc.get("keys"));
        if (answer.status != 200 || keys == null) throw new GnapError("discovery", "the issuer JWKS answered " + answer.status);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object key : keys) {
            Map<String, Object> one = Json.map(key);
            if (one != null) out.add(one);
        }
        List<Map<String, Object>> published = List.copyOf(out);
        jwks = published;
        return published;
    }

    /** Called with the {@link #pending} lock held. */
    private void sweep() {
        // Insertion order is creation order, so the expired entries are the
        // oldest: opened from the front until the first one still live.
        long cutoff = System.currentTimeMillis() - pendingTtlMs();
        var oldest = pending.entrySet().iterator();
        while (oldest.hasNext()) {
            Map.Entry<String, Held> entry = oldest.next();
            OpenedPending opened = openPending(entry.getKey(), entry.getValue());
            if (opened.status() == CacheSeal.Status.MISSING_KEY) break;
            if (opened.status() == CacheSeal.Status.OPENED && opened.item().createdAt >= cutoff) break;
            oldest.remove();
        }
        while (pending.size() > 1000) pending.remove(pending.keySet().iterator().next());
    }

    private static String grantId(String uri) {
        if (uri == null) return null;
        try {
            String path = URI.create(uri).getPath();
            if (path == null) return null;
            String[] parts = path.split("/");
            String last = "";
            for (String part : parts) if (!part.isEmpty()) last = part;
            return last.isEmpty() ? null : java.net.URLDecoder.decode(last, StandardCharsets.UTF_8);
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    private static String first(Map<String, List<String>> names, String key) {
        List<String> values = names.get(key);
        return values == null || values.isEmpty() || values.get(0) == null || values.get(0).isBlank() ? null : values.get(0);
    }

    private static List<String> stringList(Object value) {
        List<Object> list = Json.list(value);
        if (list == null) return null;
        List<String> out = new ArrayList<>();
        for (Object item : list) if (item instanceof String text) out.add(text);
        return out;
    }

    private static List<String[]> params(Object value) {
        List<String[]> pairs = new ArrayList<>();
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                if (entry.getValue() instanceof List<?> list) {
                    for (Object item : list) if (item instanceof String text) pairs.add(new String[]{key, text});
                } else if (entry.getValue() instanceof String text) pairs.add(new String[]{key, text});
            }
            return pairs;
        }
        if (value instanceof String text) {
            String query = text;
            if (text.matches("(?i)^[a-z][a-z0-9+.-]*:.*") || text.startsWith("/")) query = URI.create(text).getRawQuery();
            else if (text.startsWith("?") || text.startsWith("#")) query = text.substring(1);
            if (query == null) return pairs;
            for (String part : query.split("&")) {
                if (part.isEmpty()) continue;
                int eq = part.indexOf('=');
                String key = eq < 0 ? part : part.substring(0, eq);
                String raw = eq < 0 ? "" : part.substring(eq + 1);
                pairs.add(new String[]{decode(key), decode(raw)});
            }
            return pairs;
        }
        throw new GnapError("validation", "the finish redirect could not be read");
    }

    private static String decode(String value) {
        return java.net.URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    public static final class Continuation {
        public final String uri;
        public final String accessToken;
        public final Double wait;

        public Continuation(String uri, String accessToken, Double wait) {
            this.uri = uri;
            this.accessToken = accessToken;
            this.wait = wait;
        }

        /** The access token is never printed. */
        @Override
        public String toString() {
            return "Continuation[uri=" + uri + ", accessToken=<redacted>, wait=" + wait + "]";
        }
    }

    public static final class Pending {
        /** The id to keep and pass to {@link #finishRedirect}: an independent random value. */
        public String id;
        /**
         * Always null on a {@code Pending} this client hands out: the finish
         * nonces stay inside the client's sealed entry. Kept so that code
         * compiled against earlier versions still links.
         */
        @Deprecated
        public String clientNonce;
        /** Always null on a {@code Pending} this client hands out; see {@link #clientNonce}. */
        @Deprecated
        public String serverNonce;
        public Continuation continuation;
        public long continueNotBefore;
        public String grantEndpoint;
        public long createdAt;
        public Object context;
        public String instanceId;
        public String expectedSub;

        /** The nonces and the continuation token are never printed. */
        @Override
        public String toString() {
            return "Pending[id=<redacted>, clientNonce=<redacted>, serverNonce=<redacted>, continuation=" + continuation
                    + ", createdAt=" + createdAt + ", expectedSub=" + expectedSub + "]";
        }
    }

    public static final class Grant {
        public String accessToken;
        public boolean bearer;
        public Object access;
        public Long expiresIn;
        public Long expiresAt;
        public Continuation manage;
        public Continuation continuation;
        public String instanceId;
        public Subject.Person subject;
        public String grantId;

        /** The access token and the manage and continuation tokens are never printed. */
        @Override
        public String toString() {
            return "Grant[accessToken=<redacted>, bearer=" + bearer + ", expiresAt=" + expiresAt + ", manage=" + manage
                    + ", continuation=" + continuation + ", subject=" + (subject == null ? null : subject.sub) + ", grantId=" + grantId + "]";
        }
    }

    public static final class GrantResult {
        public final String redirectUrl;
        public final Pending pending;
        public final Grant grant;

        public GrantResult(String redirectUrl, Pending pending, Grant grant) {
            this.redirectUrl = redirectUrl;
            this.pending = pending;
            this.grant = grant;
        }

        @Override
        public String toString() {
            return "GrantResult[redirectUrl=" + redirectUrl + ", pending=" + pending + ", grant=" + grant + "]";
        }
    }

    public static final class Finished {
        public final Grant grant;

        public Finished(Grant grant) { this.grant = grant; }

        @Override
        public String toString() {
            return "Finished[grant=" + grant + "]";
        }
    }
}
