// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import com.iyasec.gnap.CacheKeyProvider;
import com.iyasec.gnap.CacheLifetimes;
import com.iyasec.gnap.CacheSeal;
import com.iyasec.gnap.Caught;
import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.Subject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * Which local sessions belong to which person and which provider session
 * (docs/token-cache.md).
 *
 * <p>An {@link Index} keeps four kinds of entry in a {@link SessionStore}:
 * {@code session/<slot>}, one per local session, and {@code person/},
 * {@code email/} and {@code sid/} entries, each the list of local sessions
 * one subject, address or provider session holds. Every slot is a keyed
 * hash ({@link CacheSeal#slot}), never the identifier, and every value is
 * sealed with AES-256-GCM when the index has a key provider. Every change
 * after a read is a compare-and-set, so indexes in several processes over one
 * store do not lose each other's changes. A list may name a session that is
 * gone (another process removed it between two steps); a lookup checks each
 * session it finds against its own entry and drops the stale names.
 */
public final class SessionIndex {
    private SessionIndex() {}

    static final String SESSION = "ssf-session";
    static final String PERSON = "ssf-person";
    static final String EMAIL = "ssf-email";
    static final String SID = "ssf-sid";
    private static final int CAS_ROUNDS = 1000;

    public static final class Tracked {
        public final String localId;
        public final String person;
        public final String email;
        public final String idpSession;
        public final Long expiresAt;

        public Tracked(String localId, String person, String email, String idpSession, Long expiresAt) {
            this.localId = localId;
            this.person = person;
            this.email = email;
            this.idpSession = idpSession;
            this.expiresAt = expiresAt;
        }

        /** The local session id (often a cookie) and the provider session are not printed. */
        @Override
        public String toString() {
            return "Tracked[localId=<redacted>, person=" + person + ", idpSession=" + (idpSession == null ? null : "<redacted>")
                    + ", expiresAt=" + expiresAt + "]";
        }
    }

    /**
     * A person's session, indexed by person identifier, provider session and
     * email. An email is matched only when verified
     * ({@link Subject.Person#emailVerified}), so an unverified one is not
     * indexed.
     */
    public static Tracked fromPerson(String localId, Subject.Person person, Long expiresAt) {
        String email = person != null && person.emailVerified() ? person.email : null;
        return new Tracked(localId, person == null ? null : person.sub, email, person == null ? null : person.sid, expiresAt);
    }

    /** The receiver's default lifetimes: no idle timeout, the 30-day absolute lifetime. */
    static CacheLifetimes indexLifetimes() {
        return new CacheLifetimes(0, CacheLifetimes.DEFAULT_ABSOLUTE_SEC);
    }

    /**
     * The session index over a store. With no key provider the values are
     * plain JSON (the slots are still SHA-256 hashes), and the index logs one
     * warning naming the option to set.
     *
     * <p>Lifetimes: an entry ends at its own {@code expiresAt} as before, and
     * at the absolute lifetime (30 days by default). The idle timeout is off
     * unless given: an index entry is read only when a Shared Signals event
     * arrives, so timing it out while the application's session lives on
     * would only stop revocation from reaching that session. An application
     * that turns it on calls {@link #touch} on each request.
     */
    public static class Index {
        private final SessionStore store;
        private final CacheKeyProvider keys;
        private final CacheLifetimes lifetimes;
        private volatile LongSupplier clock = System::currentTimeMillis;

        /** The default: an in-memory store sealed under a random key of this process. */
        public Index() {
            this(new SessionStore.Memory(), CacheKeyProvider.random(), indexLifetimes());
        }

        /**
         * An index over an application's store. Give the same key provider
         * ({@link CacheKeyProvider#of}) to every process that shares the
         * store; null leaves the values in plain JSON and logs one warning.
         */
        public Index(SessionStore store, CacheKeyProvider keys) {
            this(store, keys, indexLifetimes());
        }

        public Index(SessionStore store, CacheKeyProvider keys, CacheLifetimes lifetimes) {
            this.store = Objects.requireNonNull(store, "store");
            this.keys = keys;
            this.lifetimes = lifetimes == null ? indexLifetimes() : lifetimes;
            if (keys == null) {
                System.getLogger(SessionIndex.class.getName()).log(System.Logger.Level.WARNING,
                        "The Shared Signals session index's store has no CacheKeyProvider, so its entries are kept in plain JSON."
                                + " Pass one to new SessionIndex.Index(store, CacheKeyProvider.of(...)) (docs/token-cache.md).");
            }
        }

        /** For tests: the clock lifetimes are measured on. */
        void clock(LongSupplier clock) { this.clock = clock; }

        public Tracked get(String localId) {
            Entry found = read(localId);
            return found == null ? null : found.tracked;
        }

        /**
         * Every session the store can list. This needs {@link SessionStore#keys}:
         * a store that keeps its default (which lists nothing) gives an empty
         * snapshot, and {@link SignalsReceiver#start} then sends Add Subject
         * only for sessions tracked after it.
         */
        public List<Tracked> snapshot() {
            List<Tracked> out = new ArrayList<>();
            for (String key : store.keys("session/")) {
                Entry found = readSlot(key.substring("session/".length()));
                if (found != null) out.add(found.tracked);
            }
            return out;
        }

        public void add(Tracked session) {
            long now = clock.getAsLong();
            Tracked kept = new Tracked(session.localId, session.person,
                    session.email == null ? null : session.email.toLowerCase(Locale.ROOT),
                    session.idpSession, session.expiresAt);
            String slot = slot(SESSION, session.localId);
            // A sign-in's marker: written once here, kept by every later
            // re-seal, readable without the key (SignalsReceiver's late
            // revocations match on it), and bound into the envelope's AAD.
            String value = encodeEntry(slot, new Entry(kept, now, now, 0, newMarker()));
            // The lists first: a session that is stored is always findable by
            // a revocation. A list this process cannot open refuses the add,
            // and what this add put in the other lists is taken out again.
            String[][] names = {{PERSON, kept.person}, {EMAIL, kept.email}, {SID, kept.idpSession}};
            List<String[]> added = new ArrayList<>();
            try {
                for (String[] name : names) {
                    if (name[1] == null || name[1].isEmpty()) continue;
                    // Only a name this add put in is rolled back. A name that was
                    // listed already (the same session tracked again) belongs to
                    // the session stored before, and a rollback leaves it.
                    if (edit(name[0], name[1], ids -> ids.add(kept.localId), false)) added.add(name);
                }
            } catch (GnapError err) {
                // A list it cannot open, or a store too contended to update:
                // nothing of this add is left behind, and the caller may retry.
                Caught.warn(err);
                rollBack(added, kept.localId);
                throw new GnapError("cache", "the session could not be tracked now; try again", err);
            } catch (RuntimeException err) {
                // A key provider's own failure propagates, after the rollback.
                Caught.warn(err);
                rollBack(added, kept.localId);
                throw err;
            }
            String before = null;
            boolean written = false;
            for (int round = 0; round < CAS_ROUNDS && !written; round++) {
                before = store.get("session/" + slot);
                written = store.compareAndSet("session/" + slot, before, value);
            }
            if (!written) {
                // Names go only when no session stands in the slot: one another
                // writer stored there (the same local session) needs them.
                if (slotHolds(slot, null)) rollBack(added, kept.localId);
                throw new GnapError("cache", "the session could not be tracked now (too many concurrent writers); try again");
            }
            // Each list is written again (a fresh revision) now that the
            // session exists, so a lookup that pruned the name in between,
            // seeing no session yet, either sees this write and keeps the
            // name, or is followed by it.
            for (String[] name : names) {
                if (name[1] == null || name[1].isEmpty()) continue;
                try {
                    edit(name[0], name[1], ids -> ids.add(kept.localId), true);
                } catch (RuntimeException err) {
                    // A lookup may have pruned the name since the first phase,
                    // so the session might not be listed: a session no
                    // revocation can find is not kept. It is deleted (unless
                    // another writer replaced it meanwhile), and the caller
                    // may retry.
                    Caught.warn(err);
                    boolean deleted = false;
                    try {
                        deleted = store.compareAndSet("session/" + slot, value, null);
                    } catch (RuntimeException failed) {
                        Caught.warn(failed);
                    }
                    // The names go only when no session is left for them:
                    // deleted, or the slot empty. A session still in the slot
                    // (this add's own, its delete failed, or another writer's)
                    // keeps them, so a revocation still finds it even if the
                    // caller does not end it; a lookup prunes them once it is
                    // gone.
                    if (deleted || slotHolds(slot, null)) rollBack(added, kept.localId);
                    throw new GnapError("cache", "the session could not be tracked now; try again", err);
                }
            }
            // The session is stored and listed: from here on the add returns normally.
            try {
                Entry replaced = before == null ? null : decodeEntry(slot, before).entry;
                if (replaced != null) unlist(replaced.tracked, kept);
            } catch (RuntimeException err) {
                // A list this process cannot open or update keeps the old name,
                // and a lookup prunes it.
                Caught.warn(err);
            }
        }

        /**
         * Whether the session slot holds {@code value} now ({@code null}:
         * is empty); a read that fails counts as not.
         */
        private boolean slotHolds(String slot, String value) {
            try {
                return java.util.Objects.equals(store.get("session/" + slot), value);
            } catch (RuntimeException err) {
                Caught.warn(err);
                return false;
            }
        }

        /** Takes the local session out of the lists an add had put it in; best effort. */
        private void rollBack(List<String[]> added, String localId) {
            for (String[] name : added) {
                try {
                    edit(name[0], name[1], ids -> ids.remove(localId), false);
                } catch (RuntimeException err) {
                    // A lookup prunes a name whose session does not exist.
                    Caught.warn(err);
                }
            }
        }

        public void remove(String localId) {
            String slot = slot(SESSION, localId);
            for (int round = 0; round < CAS_ROUNDS; round++) {
                String before = store.get("session/" + slot);
                if (before == null) return;
                if (!store.compareAndSet("session/" + slot, before, null)) continue;
                try {
                    Entry gone = decodeEntry(slot, before).entry;
                    if (gone != null) unlist(gone.tracked, null);
                } catch (RuntimeException err) {
                    // The session is gone; a list this process cannot open
                    // keeps its name until a lookup prunes it.
                    Caught.warn(err);
                }
                return;
            }
            throw new GnapError("cache", "the session index could not remove a session (too many concurrent writers); try again");
        }

        /**
         * Marks a session used now. With an idle timeout, an application calls
         * this on each request; it writes at most once a minute, by
         * compare-and-set, and does nothing for an entry that has gone.
         */
        public void touch(String localId) {
            String slot = slot(SESSION, localId);
            String raw = store.get("session/" + slot);
            if (raw == null) return;
            Read read = decodeEntry(slot, raw);
            // Sealed under a key this process lacks: another process's, kept.
            if (read.status == CacheSeal.Status.MISSING_KEY) return;
            Entry found = read.entry;
            long now = clock.getAsLong();
            if (found == null || expired(found, now)) {
                if (store.compareAndSet("session/" + slot, raw, null) && found != null) unlist(found.tracked, null);
                return;
            }
            if (!lifetimes.due(found.lastUsedAt, now)) return;
            long seen = found.startedAt() > 0 ? found.firstSeenAt : now;
            store.compareAndSet("session/" + slot, raw, encodeEntry(slot, new Entry(found.tracked, found.createdAt, now, seen, found.marker)));
        }

        public List<String> byPerson(String person) {
            return person == null ? List.of() : find(PERSON, person, tracked -> person.equals(tracked.person));
        }

        public List<String> byEmail(String email) {
            if (email == null) return List.of();
            String wanted = email.toLowerCase(Locale.ROOT);
            return find(EMAIL, wanted, tracked -> wanted.equals(tracked.email));
        }

        public List<String> byIdpSession(String idpSession) {
            return idpSession == null ? List.of() : find(SID, idpSession, tracked -> idpSession.equals(tracked.idpSession));
        }

        /**
         * When a session was created, epoch milliseconds; null when it is not
         * here, cannot be opened, or carries no creation time.
         */
        Long createdAt(String localId) {
            Entry found = read(localId);
            return found == null || found.createdAt <= 0 ? null : found.createdAt;
        }

        /** How long an entry lives at most, in milliseconds; the default lifetime when the index has none. */
        long absoluteLifetimeMs() {
            long sec = lifetimes.absoluteSec > 0 ? lifetimes.absoluteSec : CacheLifetimes.DEFAULT_ABSOLUTE_SEC;
            return sec * 1000;
        }

        private List<String> find(String namespace, String value, Predicate<Tracked> match) {
            String slot = slot(namespace, value);
            List<String> listed = decodeList(namespace, slot, store.get(kind(namespace) + slot)).ids;
            List<String> out = new ArrayList<>();
            List<String> stale = new ArrayList<>();
            for (String localId : listed) {
                Entry found = read(localId);
                if (found != null && match.test(found.tracked)) out.add(localId);
                else stale.add(localId);
            }
            if (!stale.isEmpty()) {
                try {
                    // Each name is checked again inside the compare-and-set
                    // loop, so a session written meanwhile keeps its name.
                    edit(namespace, value, ids -> ids.removeIf(id -> stale.contains(id) && isStale(id, match)), false);
                } catch (GnapError err) {
                    Caught.warn(err);
                }
            }
            return out;
        }

        /**
         * Whether a listed name has no session behind it now: none, an invalid
         * or expired one, or one of another subject. A session sealed under a
         * key this process lacks is not stale.
         */
        private boolean isStale(String localId, Predicate<Tracked> match) {
            String slot = slot(SESSION, localId);
            String raw = store.get("session/" + slot);
            if (raw == null) return true;
            Read read = decodeEntry(slot, raw);
            if (read.status == CacheSeal.Status.MISSING_KEY) return false;
            if (read.entry == null || expired(read.entry, clock.getAsLong())) return true;
            return !match.test(read.entry.tracked);
        }

        /** The entry of a local session, or null; an expired or unreadable one is deleted. */
        private Entry read(String localId) {
            return readSlot(slot(SESSION, localId));
        }

        private Entry readSlot(String slot) {
            String raw = store.get("session/" + slot);
            if (raw == null) return null;
            Read read = decodeEntry(slot, raw);
            // Sealed under a key this process lacks: not available here, and kept.
            if (read.status == CacheSeal.Status.MISSING_KEY) return null;
            Entry found = read.entry;
            long now = clock.getAsLong();
            if (found != null && found.startedAt() <= 0) {
                // Written without a creation time: stamp when it was first
                // seen, once, so its absolute lifetime runs from here. A lost
                // compare-and-set means another reader stamped it first.
                found = new Entry(found.tracked, found.createdAt, found.lastUsedAt, now, found.marker);
                try {
                    String stamped = encodeEntry(slot, found);
                    if (!store.compareAndSet("session/" + slot, raw, stamped)) {
                        String current = store.get("session/" + slot);
                        Read again = current == null ? null : decodeEntry(slot, current);
                        if (again == null) return null;
                        if (again.entry != null && again.entry.startedAt() > 0) found = again.entry;
                    }
                } catch (RuntimeException err) {
                    Caught.warn(err);
                }
            }
            if (found == null || expired(found, now)) {
                if (store.compareAndSet("session/" + slot, raw, null) && found != null) unlist(found.tracked, null);
                return null;
            }
            return found;
        }

        private boolean expired(Entry entry, long now) {
            if (entry.tracked.expiresAt != null && entry.tracked.expiresAt <= now) return true;
            long started = entry.startedAt();
            return lifetimes.expired(started, entry.lastUsedAt > 0 ? entry.lastUsedAt : started, now);
        }

        /** Takes {@code old}'s names out of the lists, except those {@code kept} still has. */
        private void unlist(Tracked old, Tracked kept) {
            if (old.person != null && (kept == null || !old.person.equals(kept.person))) {
                edit(PERSON, old.person, ids -> ids.remove(old.localId), false);
            }
            if (old.email != null && (kept == null || !old.email.equals(kept.email))) {
                edit(EMAIL, old.email, ids -> ids.remove(old.localId), false);
            }
            if (old.idpSession != null && (kept == null || !old.idpSession.equals(kept.idpSession))) {
                edit(SID, old.idpSession, ids -> ids.remove(old.localId), false);
            }
        }

        /**
         * A compare-and-set loop over one list; an empty list is removed.
         * {@code force} writes it even when unchanged. Returns whether the
         * change changed the list.
         */
        private boolean edit(String namespace, String value, Consumer<LinkedHashSet<String>> change, boolean force) {
            String slot = slot(namespace, value);
            String key = kind(namespace) + slot;
            for (int round = 0; round < CAS_ROUNDS; round++) {
                String raw = store.get(key);
                ListRead read = decodeList(namespace, slot, raw);
                if (read.status == CacheSeal.Status.MISSING_KEY) {
                    // Rewriting it would drop the sessions it names. In a rolling
                    // rotation, give every process the new key before any
                    // process makes it current (docs/token-cache.md).
                    throw new GnapError("cache", "the session index holds an entry sealed under a key this process does not have");
                }
                LinkedHashSet<String> ids = new LinkedHashSet<>(read.ids);
                LinkedHashSet<String> before = new LinkedHashSet<>(ids);
                change.accept(ids);
                boolean changed = !ids.equals(before);
                if (raw == null && ids.isEmpty()) return false;
                if (raw != null && !changed && !ids.isEmpty() && !force && read.status == CacheSeal.Status.OPENED) return false;
                String next = ids.isEmpty() ? null : encode(namespace, slot, listJson(ids));
                if (store.compareAndSet(key, raw, next)) return changed;
            }
            throw new GnapError("cache", "the session index could not update an entry (too many concurrent writers); try again");
        }

        private String slot(String namespace, String id) {
            return CacheSeal.slot(keys, namespace, id == null ? "" : id);
        }

        private static String kind(String namespace) {
            return switch (namespace) {
                case PERSON -> "person/";
                case EMAIL -> "email/";
                case SID -> "sid/";
                default -> "session/";
            };
        }

        private String encode(String namespace, String slot, String json) {
            if (keys == null) return json;
            byte[] plain = json.getBytes(StandardCharsets.UTF_8);
            try {
                return CacheSeal.seal(keys, namespace, slot, plain);
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        }

        /** The JSON inside a value, and whether it opened, lacked a key, or is invalid. */
        private Decoded decode(String namespace, String slot, String raw) {
            if (raw == null) return new Decoded(CacheSeal.Status.INVALID, null);
            if (keys == null) return new Decoded(CacheSeal.Status.OPENED, raw);
            CacheSeal.Opened opened = CacheSeal.read(keys, namespace, slot, raw);
            if (opened.status() != CacheSeal.Status.OPENED) return new Decoded(opened.status(), null);
            byte[] plain = opened.plaintext();
            try {
                return new Decoded(CacheSeal.Status.OPENED, new String(plain, StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        }

        private Read decodeEntry(String slot, String raw) {
            Decoded decoded = decode(SESSION, slot, raw);
            if (decoded.status != CacheSeal.Status.OPENED) return new Read(decoded.status, null);
            try {
                Map<String, Object> doc = Json.map(Json.parse(decoded.json));
                if (doc == null || !(doc.get("localId") instanceof String localId)) return new Read(CacheSeal.Status.INVALID, null);
                Tracked tracked = new Tracked(localId, text(doc.get("person")), text(doc.get("email")), text(doc.get("idpSession")),
                        doc.get("expiresAt") instanceof Number number ? number.longValue() : null);
                long created = doc.get("createdAt") instanceof Number number ? number.longValue() : 0L;
                long used = doc.get("lastUsedAt") instanceof Number number ? number.longValue() : created;
                long seen = doc.get("firstSeenAt") instanceof Number number ? number.longValue() : 0L;
                String marker = doc.get("marker") instanceof String text ? text : null;
                return new Read(CacheSeal.Status.OPENED, new Entry(tracked, created, used, seen, marker));
            } catch (RuntimeException err) {
                // Not an entry of this index: treated as absent and deleted.
                Caught.warn(err);
                return new Read(CacheSeal.Status.INVALID, null);
            }
        }

        private ListRead decodeList(String namespace, String slot, String raw) {
            // A value that is invalid (a legacy entry, a changed byte) is an
            // empty list, and the next edit replaces it. One sealed under a key
            // this process lacks is empty here and is never rewritten.
            if (raw == null) return new ListRead(CacheSeal.Status.OPENED, List.of());
            Decoded decoded = decode(namespace, slot, raw);
            if (decoded.status != CacheSeal.Status.OPENED) return new ListRead(decoded.status, List.of());
            try {
                Object parsed = Json.parse(decoded.json);
                // {"rev":…,"ids":[…]}; a bare array is the earlier form.
                Map<String, Object> doc = Json.map(parsed);
                List<Object> items = doc != null ? Json.list(doc.get("ids")) : Json.list(parsed);
                List<String> out = new ArrayList<>();
                if (items != null) for (Object item : items) if (item instanceof String id) out.add(id);
                return new ListRead(CacheSeal.Status.OPENED, out);
            } catch (RuntimeException err) {
                Caught.warn(err);
                return new ListRead(CacheSeal.Status.INVALID, List.of());
            }
        }

        /**
         * A list's value: its names and a random revision, so that no two
         * writes are the same bytes, sealed or not. A compare-and-set
         * against a value read before another writer's change then always
         * fails, even when that change put the same names back.
         */
        private static String listJson(java.util.Collection<String> ids) {
            byte[] rev = new byte[16];
            REVISIONS.nextBytes(rev);
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("rev", Json.b64url(rev));
            doc.put("ids", new ArrayList<>(ids));
            return Json.dumps(doc);
        }

        private static final java.security.SecureRandom REVISIONS = new java.security.SecureRandom();

        private String encodeEntry(String slot, Entry entry) {
            String json = entryJson(entry.tracked, entry.createdAt, entry.lastUsedAt, entry.firstSeenAt, entry.marker);
            if (keys == null) return json;
            byte[] plain = json.getBytes(StandardCharsets.UTF_8);
            try {
                return CacheSeal.seal(keys, SESSION, slot, plain, entry.marker);
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        }

        private static String newMarker() {
            byte[] bytes = new byte[16];
            REVISIONS.nextBytes(bytes);
            return Json.b64url(bytes);
        }

        /** The sign-in marker of the value in a session slot, read without any key; null if none. */
        private String markerOfRaw(String raw) {
            if (raw == null) return null;
            if (keys != null) return CacheSeal.marker(raw);
            try {
                Map<String, Object> doc = Json.map(Json.parse(raw));
                return doc != null && doc.get("marker") instanceof String text ? text : null;
            } catch (RuntimeException err) {
                Caught.warn(err);
                return null;
            }
        }

        /**
         * The sessions listed under a name that this process cannot open,
         * each as {localId, marker} (the marker null when the entry has
         * none); an entry {localId null, null} when the list itself is
         * sealed under a key this process lacks.
         */
        List<String[]> unreadable(String namespace, String value) {
            if (value == null) return List.of();
            String slot = slot(namespace, value);
            ListRead read = decodeList(namespace, slot, store.get(kind(namespace) + slot));
            if (read.status == CacheSeal.Status.MISSING_KEY) return List.<String[]>of(new String[] {null, null});
            List<String[]> out = new ArrayList<>();
            for (String localId : read.ids) {
                String sessionSlot = slot(SESSION, localId);
                String raw = store.get("session/" + sessionSlot);
                if (raw != null && decodeEntry(sessionSlot, raw).status == CacheSeal.Status.MISSING_KEY) {
                    out.add(new String[] {localId, markerOfRaw(raw)});
                }
            }
            return out;
        }

        /**
         * The sign-in marker in a session's slot now, or null: written once
         * when the session is tracked, readable without the key.
         */
        public String markerOf(String localId) {
            return markerOfRaw(store.get("session/" + slot(SESSION, localId)));
        }

        /**
         * Deletes a session only while its slot holds the sign-in
         * {@code marker}, by compare-and-set, without opening it; a newer
         * sign-in in the same slot is kept. Its names are left for a lookup
         * to prune. True when that sign-in is gone afterwards.
         */
        boolean removeIfMarker(String localId, String marker) {
            if (marker == null) return false;
            String slot = slot(SESSION, localId);
            for (int round = 0; round < CAS_ROUNDS; round++) {
                String raw = store.get("session/" + slot);
                if (raw == null || !marker.equals(markerOfRaw(raw))) return true;
                if (store.compareAndSet("session/" + slot, raw, null)) return true;
            }
            throw new GnapError("cache", "the session index could not remove a session (too many concurrent writers); try again");
        }

        private static String entryJson(Tracked tracked, long createdAt, long lastUsedAt, long firstSeenAt, String marker) {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("localId", tracked.localId);
            if (tracked.person != null) doc.put("person", tracked.person);
            if (tracked.email != null) doc.put("email", tracked.email);
            if (tracked.idpSession != null) doc.put("idpSession", tracked.idpSession);
            if (tracked.expiresAt != null) doc.put("expiresAt", tracked.expiresAt);
            doc.put("createdAt", createdAt);
            doc.put("lastUsedAt", lastUsedAt);
            if (firstSeenAt > 0) doc.put("firstSeenAt", firstSeenAt);
            if (marker != null) doc.put("marker", marker);
            return Json.dumps(doc);
        }

        private static String text(Object value) {
            return value instanceof String text ? text : null;
        }

        @Override
        public String toString() {
            return "SessionIndex.Index[store=" + store.getClass().getSimpleName() + ", sealed=" + (keys != null) + ", " + lifetimes + "]";
        }
    }

    /**
     * A session's entry. {@code createdAt} is 0 when the entry was written
     * without it; {@code firstSeenAt} is then when this index first read it,
     * stamped once, and measures its absolute lifetime. A late revocation
     * still treats the creation time as unknown, and so covers it.
     */
    private record Entry(Tracked tracked, long createdAt, long lastUsedAt, long firstSeenAt, String marker) {
        /** The time the lifetimes are measured from. */
        long startedAt() {
            return createdAt > 0 ? createdAt : firstSeenAt;
        }
    }

    private record Decoded(CacheSeal.Status status, String json) {}

    private record Read(CacheSeal.Status status, Entry entry) {}

    private record ListRead(CacheSeal.Status status, List<String> ids) {}

    /**
     * The index a receiver builds by default: an in-memory store bounded at
     * {@code max} keys of each kind, sealed under a random key held only in
     * this process.
     */
    public static final class Memory extends Index {
        public Memory() { this(100_000); }

        public Memory(int max) {
            super(new SessionStore.Memory(max), CacheKeyProvider.random(), indexLifetimes());
        }
    }
}
