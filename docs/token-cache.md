---
title: State the client keeps
---

# State the client keeps

`GnapClient` returns every grant to the application, and the application keeps it: the library has no grant cache. What the library itself keeps between calls is small, and this page says how each piece is protected:

| State | Where | Keyed by | Value | Lifetime |
|---|---|---|---|---|
| Grants in progress (between `requestGrant` and the finish) | `GnapClient`, in memory | A keyed hash of the pending id, an independent random value (32 bytes, base64url) that the application keeps | Sealed with AES-256-GCM: the finish nonces (kept only here; `Pending.clientNonce` and `serverNonce` are always null) and the continuation URI and token | `transactionTtlSec` (600 s), capped by `tokenCache.absoluteLifetimeSec`; at most 1,000 |
| Finishes already used | `GnapClient`, in memory | A keyed hash of the interaction hash | none | The newest 1,000 |
| Continuations revoked (`revoke`) | `GnapClient`, in memory | A keyed hash of the continuation URI | none | The newest 10,000 |
| Rotations in flight | `GnapClient`, in memory | A keyed hash of the manage URI and token | The rotation's result, while it runs | Until the rotation answers |
| The Shared Signals session index | `SignalsReceiver`'s `SessionIndex.Index`, over a `SessionStore` | Keyed hashes of the local session id, the subject, the email address and the provider session | Sealed with AES-256-GCM when the index has a key provider | The entry's own `expiresAt`, and `absoluteLifetimeSec` (30 days) |

## What is on by default

Nothing below needs configuration, a service, or a dependency the library did not already have. AES-GCM and HMAC-SHA-256 are the JDK's own (`javax.crypto`).

- **Sealed entries.** Each grant in progress, and each entry of the receiver's default session index, is an envelope `{"v":1,"kid":…,"nonce":…,"ct":…}`: AES-256-GCM with a fresh random 12-byte nonce per write and a 128-bit tag. The additional authenticated data is `"iya-token-cache/v1"`, the store's namespace, the slot and the kid, each as a four-byte big-endian length and its UTF-8 bytes, so an envelope copied to another slot does not open. The key is `CacheKeyProvider.random()`: 32 random bytes made when the `GnapClient` (or the index) is built, held only in that object's memory, never written anywhere and never printed.
- **Hashed slot keys.** No map is keyed by an identifier. The slot is base64url HMAC-SHA-256 under the provider's index key of the namespace and the identifier (length-prefixed), or SHA-256 of the same bytes when an application store has no provider.
- **Lifetimes checked at read.** There is no timer. A grant in progress older than its lifetime is refused at the finish and dropped at the next insert; an index entry past its lifetime is deleted when it is read and reported as absent. The size bounds stay at the insert.
- **Compare-and-set.** Every change the session index makes after a read is a compare-and-set on the store, atomic in the built-in `SessionStore.Memory`.
- **Single-flight rotation.** Concurrent `rotate` or `ensureFresh` calls for one grant (the same manage URI and token) send one request, and every caller gets its result. A grant revoked with `revoke` while its rotation ran is not handed back.
- **Redaction.** `toString()` of `Grant`, `Continuation`, `Pending`, `GrantResult`, `Finished`, `GnapError.Continuation`, `Keys.ClientKey`, `SignalsReceiver.Unauthorized`, `SessionIndex.Tracked`, `CacheKeyProvider` and its `CacheKey` prints `<redacted>` in place of every token, nonce, key, local session id and provider session. No log line or error message of the library carries one.
- **Wiping.** Plaintext entries and key bytes held as `byte[]` are overwritten with zeros (`Arrays.fill`) once used.
- **Revocation on Shared Signals, when you run the receiver.** See below. Without a receiver nothing changes.

## Options

| Option | Default | What it does |
|---|---|---|
| `tokenCache.idleTimeoutSec` | `86400` (24 h) | The idle timeout, in seconds; `0` turns it off. Read into `Config.Resolved.tokenCache`. Grants in progress do not use it (they live minutes); pass `config().tokenCache` to a `SessionIndex.Index` to use it there (below). |
| `tokenCache.absoluteLifetimeSec` | `2592000` (30 days) | The absolute lifetime, in seconds; `0` turns it off. It caps `transactionTtlSec` for grants in progress. |
| `SessionIndex.Index(store, keys)` | off | Opt-in. Your own `SessionStore` (Redis, SQL, …) for the receiver's index, passed to `SignalsReceiver.useSessionIndex` before `start`. Several processes over one store end a session wherever it was tracked. |
| `CacheKeyProvider.of(keys, currentKid, indexKey)` | off | Opt-in. The keys for that store, the same in every process: 32-byte AES keys by kid, the kid to seal with, and a 32-byte index key. Rotate in two steps: first give every process the new key, then make it current. Entries are read by the kid in their envelope, so older ones stay readable until they expire. A process that does not yet hold the kid an entry names keeps the entry and treats it as not available here (it never deletes it), and it refuses to rewrite a session list sealed under that kid rather than lose the sessions the list names. So `track` there fails with a `GnapError` ("try again"). The person, email and provider-session lists are written before the session itself. When the add cannot finish they are taken back out if no session is left in the slot, and kept if one is, so every session the index stores is findable by a revocation; a lookup prunes a name once its session is gone. **A throw from `track` means the index does not hold that session (it may have lost the one it replaced), so the caller must end its session** and fail the sign-in; call `track` before issuing the session cookie. `untrack` still removes the session and returns normally, leaving the name in a list it cannot open for a later lookup to prune. Keep the index key, or every entry is lost. A KMS is your own `CacheKeyProvider` implementation; the library has no KMS dependency. |

```java
SessionStore shared = new MyRedisSessionStore(redis);   // implements SessionStore
CacheKeyProvider keys = CacheKeyProvider.of(Map.of("2026-12", aesKey), "2026-12", indexKey);
receiver.useSessionIndex(new SessionIndex.Index(shared, keys));
gnap.attach(receiver);
receiver.start();
```

**An application store with no key provider** keeps working: its values are plain JSON as before (the slots are still SHA-256 hashes), and the index logs one warning that names `SessionIndex.Index(store, CacheKeyProvider.of(...))`. **With a key provider**, a value that fails authentication under a key the provider holds, or is not an envelope at all (a legacy plaintext entry, a changed byte, a malformed value), is no session: it is deleted, and the person signs in again. It is never an error your code has to handle. A value sealed under a kid the provider does not have is kept and reported as absent, and an exception your provider throws from `byId` (a KMS that cannot be reached) propagates without anything being deleted. `CacheSeal.read` returns the three cases (`OPENED`, `MISSING_KEY`, `INVALID`).

**The index's idle timeout is off by default.** An index entry is read only when a Shared Signals event arrives, so timing it out while your session lives on would only stop a revocation from reaching that session. If you turn it on (`new SessionIndex.Index(store, keys, config().tokenCache)`), call `receiver.touch(localId)` on each request; it writes `lastUsedAt` back at most once a minute, by compare-and-set.

### Your store's compare-and-set

`SessionStore.compareAndSet(key, expected, next)` replaces a value only if it still equals the one read (`next == null` removes it). The interface's default reads, compares and writes under the store object's monitor, which is atomic in one process only. A store several processes share should implement it with its own conditional write: a Redis `WATCH`/`MULTI` or a script, or SQL `UPDATE … WHERE value = ?`. `SessionIndex.Index.snapshot()` needs `keys(prefix)`: `start` uses the snapshot to send Add Subject for sessions tracked before it. The default `keys` lists none, so with a store that keeps it the snapshot is empty and only sessions tracked after `start` are added; that is right for a shared store, whose sessions were added by the process that tracked them.

## Revocation on Shared Signals

When the application has configured and started a `SignalsReceiver`, the events in its `endOn` list end the sessions they name. The receiver calls your `onEndSessions`, removes those sessions from the session index through its store (so every process that shares the store sees it), and sends Remove Subject when the person has no session left. `onEndSessions` hears of every session a SET ends before any is removed. A removal that fails does not stop the others. A SET whose sessions could not all be ended here (a store or key failure, or a session sealed under a key this process does not have) is left neither acknowledged nor refused, so the transmitter delivers it again, and each delivery passes the sessions still found, a session whose removal failed among them, to `onEndSessions` again. That lasts at most `SignalsReceiver.MAX_REDELIVERY_AGE_MS` (15 minutes) from its first failure, remembered for at most 10,000 SETs; one dropped from that record to keep it bounded is past the bound when it comes again, and so is a SET whose `iat` is more than 15 minutes old. After that the SET is refused in `setErrs` and its revocation (event type, subject) is kept on a retry list in memory: at most 10,000 entries, the oldest dropped and logged, tried at each poll for at most 100 entries or 2 seconds, in turn (logged once when a poll stops before the end of the list), and kept no longer than the session index's absolute lifetime. A retry ends only sessions created by the earlier of the SET's `iat` and its first failure, plus 60 seconds of clock skew; a session whose creation time is unknown is covered. A SET refused for its signature or its content goes to `setErrs` at once, as before. When `onEndSessions` throws, the throw is logged, the sessions are still removed, and the SET is acknowledged. The default list, `Events.DEFAULT_ENDING`, is the same as in earlier versions:

An email is matched only when verified: `SessionIndex.fromPerson` indexes a person's email only when their claims carry `email_verified` as the boolean `true` (any other value, the string `"true"` included, is not verified), and an application that builds a `SessionIndex.Tracked` itself passes an email only when it is verified.

Which sessions an event names: CAEP `session-revoked` names the provider session in its subject, and only that session's sessions end. Every other ending event is about the account and ends every session of the person, found by person identifier and then by email, whatever session the subject also names. When such an event's subject names only a provider session, it ends every session of the people who own that session's sessions, and that session's own sessions when no owner is found. An owner whose session cannot be read yet is found again on redelivery.

A session this process cannot open (sealed under a key it does not hold) is never deleted within the redelivery bound: the SET stays for redelivery. Past the bound, the retry removes only the sessions it could not open at the SET's first failure, each matched by its sign-in marker: a value written once when the session is tracked, kept by every later write, readable without the key and bound into the envelope's authenticated data (`CacheSeal.seal(..., marker)`, `CacheSeal.marker`). A newer sign-in in the same place is kept, and so is a session listed after the capture. When the person's list could not be read at the first failure, nothing is captured then: a later delivery within the bound that reads the list takes the capture, and otherwise the retry stays pending, deleting nothing, until it can read the list itself. That first readable listing is the capture. A capture holds at most 1,000 sessions; one beyond that is not captured, and is kept. A session this process cannot open that has no sign-in marker is not captured either (logged once).

A SET's `iat` of zero or less counts as no `iat`.

An index entry written without a creation time is stamped with a `firstSeenAt` the first time this index reads or touches it, by compare-and-set, and its lifetimes run from then. Its creation time stays unknown, so a late revocation still covers it.

| Event | Sessions ended by default |
|---|---|
| CAEP `session-revoked` | The provider session (`sid`) the subject names; every session of the person when it names none |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | Every session of the person |
| CAEP `credential-change`, `token-claims-change`, RISC `identifier-changed` | None. Opt in with `receiver.endOn(Events.CACHE_REVOKING)` (or your own list) before `start` |

The events a new stream requests are unchanged; `identifier-changed` is requested when `endOn` names it, and handled whenever it is delivered. All eight events (`Events.CACHE_REVOKING`) remove the client's cached state for the subject: `gnap.attach(receiver)` has each of them forget the grants in progress that asked for that person (`requestGrant(…, expectedSub, …)`), or, for an event that names an email address, whose `user` named it as an `email` subject identifier, so an approval that comes back after the event is refused. `forgetPendingOf(subject)` and `forgetPendingOfEmail(address)` do the same by hand. A session index entry is removed only when its session ends, because without the entry a later revocation could not reach that session. Other events are delivered to your handlers and change nothing.

## Upgrading

The slots changed: entries are no longer keyed by the identifier. A session index kept in a store that outlives the process, which earlier versions did not offer, starts empty; with the built-in memory store nothing is kept across a restart anyway. `GnapClient.Pending.context` behaves as before: the client keeps the `Pending` it returned until the grant finishes, and reads `context` from it. It reads nothing else from that object; the finish uses the sealed copy.

## What Java cannot wipe

A `String` cannot be overwritten. Tokens arrive as `String` (the JSON parser's), the public `Grant` and `Pending` fields are `String` (and the `Pending` `requestGrant` returned stays reachable until its grant finishes, for its `context`), and the decrypted JSON of an entry is a `String` while it is parsed. Those copies stay in the heap until it is collected. The library wipes the `byte[]` copies it owns.

## Process hardening (operator's opt-in)

The library changes nothing about the process. A core dump or heap dump holds whatever is in memory, keys included. To keep them from being written:

- `ulimit -c 0` (or `LimitCORE=0` in a systemd unit) before the JVM starts;
- `-XX:-CreateCoredumpOnCrash`, and no `-XX:+HeapDumpOnOutOfMemoryError` in production;
- restrict who can attach to the process (`jcmd`, a debugger): `kernel.yama.ptrace_scope` 1 or more, and no JMX or JDWP port open.

Java has no portable call for `prctl(PR_SET_DUMPABLE)` or `mlock` before the foreign function API, and the library's bytecode is Java 17, so there is no helper here.

## Sender-constrained tokens

Unchanged: every GNAP access token is bound to the client key (`keyProof` `mtls`, `httpsig` or `jwsd`), and a bearer token is refused unless `requireBoundTokens` is `false`.
