// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import com.iyasec.gnap.Caught;
import com.iyasec.gnap.Discovery;
import com.iyasec.gnap.EmbeddedPep;
import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Http;
import com.iyasec.gnap.Json;
import com.iyasec.pep.EventStream;
import com.iyasec.pep.Pep;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * One Shared Signals poll stream (RFC 8936) for CAEP and RISC.
 *
 * <p>Thread safety: one receiver is shared by every request thread and its own
 * poll thread. {@link #track} and {@link #untrack} may be called from any
 * thread; Add Subject and Remove Subject are each one step under one lock, the
 * check, the HTTP call and the record together, so concurrent sign-ins and
 * sign-outs of one person leave the transmitter holding the subject exactly
 * while a session of theirs is tracked. {@link #start} is atomic: concurrent
 * callers start one stream and one poll loop. Configure it
 * ({@link #setAddSubjects}, {@link #usePep}, {@link #on}) before {@link #start}.
 *
 * <p>Failures: a poll that fails in any way reports the PEP's stream down and reaches
 * every caller waiting on that poll as an error (a {@link GnapError}, the failure its
 * cause); the poll loop logs it, backs off and polls again. Only a
 * {@link VirtualMachineError} stops the loop: the receiver is marked stopped
 * ({@link #isRunning} false), the PEP's stream reported down, and the error itself
 * rethrown to the caller and every waiter. A handler, {@code onEndSessions}
 * or {@code onUnauthorized} that throws is logged and the SET is still acknowledged;
 * a {@link VirtualMachineError} from one fails the poll, and the SET is delivered again.
 */
public final class SignalsReceiver {
    public static final String POLL = "urn:ietf:rfc:8936";
    private static final Pattern RETRY = Pattern.compile("publishes no|signing key|does not verify");

    private final String transmitter;
    private final Map<String, Object> tls;
    private final Function<Map<String, Object>, Map<String, String>> headers;
    private final List<String> eventsRequested;
    private volatile List<String> endOn;
    private final String description;
    private final long pollIntervalMs;
    private final int maxEvents;
    private final BiConsumer<List<String>, Event> onEnd;
    /**
     * Where tracked sessions are kept. Replaced (never changed) by
     * {@link #useSessionIndex} before {@link #start}; every compound step
     * holds its monitor.
     */
    private volatile SessionIndex.Index index;
    /** Guarded by itself, held across each Add or Remove Subject call. */
    private final Set<String> added = new LinkedHashSet<>();
    private volatile boolean addSubjects = true;
    private volatile Consumer<String> onError;
    private volatile Consumer<Unauthorized> onUnauthorized;
    /** Set when a poll's 401 was reported, so the loop polls again at the normal interval. */
    private volatile boolean unauthorizedReported;
    private volatile Pep pep;
    /** Requested or Excluded, kept across a Down report so a later good poll restores it. */
    private EventStream pepStreamState;
    private final Map<String, List<Consumer<Event>>> handlers = new ConcurrentHashMap<>();
    private volatile Map<String, Object> config;
    private volatile Map<String, Object> stream;
    private volatile List<Map<String, Object>> keys = List.of();
    private volatile long keysAt;
    /** Makes {@link #start} one step. */
    private final Object startGate = new Object();
    private volatile boolean running;
    private final List<String> ack = new ArrayList<>();
    private final Map<String, Object> errs = new LinkedHashMap<>();
    private final Object gate = new Object();
    private CompletableFuture<Boolean> inflight;
    /** The shortest wait after a failed poll. */
    static final long MIN_BACKOFF_MS = 1_000;
    /** How long {@link #stop} waits for a poll in flight. */
    static final long STOP_WAIT_MS = 30_000;
    /** Orders a poll's report to the PEP against {@link #stop}'s. */
    private final Object pepGate = new Object();
    private ScheduledExecutorService scheduler;
    private volatile ScheduledFuture<?> timer;
    private volatile Thread pollThread;

    public SignalsReceiver(String transmitter, BiConsumer<List<String>, Event> onEnd, Map<String, Object> tls,
                           Function<Map<String, Object>, Map<String, String>> headers, Long pollIntervalMs) {
        if (onEnd == null) throw new GnapError("config", "onEndSessions is required");
        if (transmitter == null || (!transmitter.startsWith("https://") && !transmitter.startsWith("http://"))) {
            throw new GnapError("config", "transmitter must be an http(s) URL");
        }
        this.transmitter = transmitter.replaceAll("/+$", "");
        this.tls = tls == null ? Map.of() : tls;
        this.headers = headers;
        this.eventsRequested = new ArrayList<>(Events.DEFAULT_EVENTS_REQUESTED);
        this.endOn = List.copyOf(Events.DEFAULT_ENDING);
        this.description = null;
        if (pollIntervalMs != null && pollIntervalMs <= 0) {
            throw new GnapError("config", "pollIntervalMs must be a positive number of milliseconds, not " + pollIntervalMs);
        }
        this.pollIntervalMs = pollIntervalMs == null ? 5000 : pollIntervalMs;
        this.maxEvents = 50;
        this.onEnd = onEnd;
        this.index = new SessionIndex.Memory();
    }

    public Map<String, Object> stream() { return stream; }

    /**
     * The session index this receiver tracks sessions in. The default is
     * {@link SessionIndex.Memory}: in this process, sealed under a random key.
     * Receivers in several processes that are given indexes over one shared
     * {@link SessionStore} (with one {@link com.iyasec.gnap.CacheKeyProvider})
     * end a session wherever it was tracked. Call before {@link #track} and
     * {@link #start}.
     */
    public void useSessionIndex(SessionIndex.Index index) {
        if (index == null) throw new GnapError("config", "the session index is required");
        this.index = index;
    }

    /**
     * The event types that end the sessions they name ({@code onEndSessions}
     * and removal from the index). The default is {@link Events#DEFAULT_ENDING};
     * add {@link Events#CREDENTIAL_CHANGE}, {@link Events#TOKEN_CLAIMS_CHANGE} or
     * {@link Events#IDENTIFIER_CHANGED} to end sessions on those too. A type
     * not already requested is added to the events requested. Call before
     * {@link #start}.
     */
    public SignalsReceiver endOn(List<String> events) {
        if (events == null) throw new GnapError("config", "endOn needs a list of event types");
        this.endOn = List.copyOf(events);
        for (String type : events) if (!eventsRequested.contains(type)) eventsRequested.add(type);
        return this;
    }

    /** The event types this receiver asks a new stream for, and adds to a reused one. */
    public List<String> eventsRequested() { return List.copyOf(eventsRequested); }

    /** The session index in use. */
    public SessionIndex.Index sessionIndex() { return index; }

    /**
     * Marks a tracked session used now (see {@link SessionIndex.Index#touch});
     * only an index given an idle timeout needs it.
     */
    public void touch(String localId) { index.touch(localId); }

    /** Add and Remove Subject. Default true. Set before {@link #start}. */
    public void setAddSubjects(boolean addSubjects) { this.addSubjects = addSubjects; }

    /** A refusal or failure line. Without one, the line is printed. */
    public void setOnError(Consumer<String> onError) { this.onError = onError; }

    /**
     * A 401 from the transmitter, as reported to {@link #setOnUnauthorized}: the
     * request's method and URL, and the {@code Authorization} header the headers
     * function supplied for it ({@code null} when there was none), so the
     * application can tell which credential was refused.
     */
    public record Unauthorized(int status, String method, String url, String authorization) {
        /** The Authorization header carries a token and is never printed. */
        @Override
        public String toString() {
            return "Unauthorized[status=" + status + ", method=" + method + ", url=" + url
                    + ", authorization=" + (authorization == null ? null : "<redacted>") + "]";
        }
    }

    /**
     * Called when the transmitter answers 401 to any of this receiver's calls,
     * typically because the access token the headers function supplies was revoked
     * or its grant finalized. The application drops the credential it cached so the
     * headers function obtains a new one; the next poll, at the normal interval
     * rather than the failure back-off, uses it. Exceptions it throws are logged.
     */
    public void setOnUnauthorized(Consumer<Unauthorized> onUnauthorized) { this.onUnauthorized = onUnauthorized; }

    /**
     * The embedded PEP whose policy events ride this stream. Call before
     * {@link #start}. A PEP that does not want events (not local, and no
     * Permit cache) is ignored.
     */
    public void usePep(Pep pep) {
        if (pep == null || !EmbeddedPep.wantsEvents(pep)) {
            this.pep = null;
            return;
        }
        this.pep = pep;
        if (!eventsRequested.contains(Pep.POLICIES_CHANGED_EVENT)) eventsRequested.add(Pep.POLICIES_CHANGED_EVENT);
        on(Pep.POLICIES_CHANGED_EVENT, event -> {
            try {
                pep.onPolicyEvent(EmbeddedPep.toJson(event.payload));
            } catch (VirtualMachineError err) {
                throw err;
            } catch (Throwable err) {
                Caught.error(err);
            }
        });
    }

    /**
     * Tracks a local session. A {@link GnapError} ("try again") means the
     * index could not keep it: end the application's session (or refuse the
     * sign-in) rather than keep one no revocation can reach.
     */
    public void track(SessionIndex.Tracked session) {
        SessionIndex.Tracked replaced;
        SessionIndex.Index index = this.index;
        RuntimeException failed = null;
        boolean replacedGone = false;
        synchronized (index) {
            replaced = index.get(session.localId);
            try {
                index.add(session);
            } catch (RuntimeException err) {
                Caught.warn(err);
                failed = err;
                // The add took the session it replaced with it.
                replacedGone = replaced != null && index.get(session.localId) == null;
            }
        }
        if (failed != null) {
            // Outside the index lock: Remove Subject takes added, then index.
            if (replacedGone) subjectGone(replaced);
            throw failed;
        }
        if (replaced != null) subjectGone(replaced);
        subjectAdded(session);
    }

    public void untrack(String localId) {
        SessionIndex.Tracked gone;
        SessionIndex.Index index = this.index;
        synchronized (index) {
            gone = index.get(localId);
            index.remove(localId);
        }
        if (gone != null) subjectGone(gone);
    }
    public SignalsReceiver on(String type, Consumer<Event> handler) {
        handlers.computeIfAbsent(type, key -> new CopyOnWriteArrayList<>()).add(handler);
        return this;
    }

    public void start() {
        synchronized (startGate) {
            if (running) return;
            startNow();
        }
        loop();
    }

    private void startNow() {
        config = discover();
        jwks(true);
        stream = ensureStream();
        if (pep != null) {
            Boolean delivered = carries(stream, "events_delivered");
            Boolean requested = carries(stream, "events_requested");
            boolean carried = delivered != null ? delivered : requested != null ? requested : true;
            pepStreamState = carried ? EventStream.REQUESTED : EventStream.EXCLUDED;
            notePep(pepStreamState);
        }
        Object endpoint = delivery(stream).get("endpoint_url");
        if (!(endpoint instanceof String)) throw new GnapError("ssf", "the stream has no poll endpoint_url");
        if (addSubjects && pep != null) {
            String application = pep.config().application;
            if (application != null && !application.isEmpty()) {
                Map<String, Object> subject = new LinkedHashMap<>();
                subject.put("format", "opaque");
                subject.put("id", application);
                addSubject(subject, "the application its PEP hears about");
            }
        }
        List<SessionIndex.Tracked> tracked;
        synchronized (index) {
            tracked = index.snapshot();
        }
        for (SessionIndex.Tracked session : tracked) subjectAdded(session);
        running = true;
    }

    /**
     * Stops polling. A poll already in flight is waited for (up to
     * {@link #STOP_WAIT_MS}) before the PEP is told the stream is down, as
     * Rust joins its poll thread first; and a poll that finishes after this
     * reports nothing, so the PEP is never left believing a stopped stream
     * carries its events.
     */
    public void stop() {
        ScheduledExecutorService stopping;
        synchronized (pepGate) {
            running = false;
            stopping = scheduler;
        }
        if (timer != null) timer.cancel(false);
        if (stopping != null) {
            stopping.shutdownNow();
            if (Thread.currentThread() != pollThread) {
                try {
                    stopping.awaitTermination(STOP_WAIT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException err) {
                    Caught.warn(err);
                    Thread.currentThread().interrupt();
                }
            }
        }
        synchronized (pepGate) {
            notePep(EventStream.DOWN);
        }
    }

    public boolean pollOnce() {
        CompletableFuture<Boolean> future;
        boolean owner;
        synchronized (gate) {
            if (inflight != null) {
                future = inflight;
                owner = false;
            } else {
                future = inflight = new CompletableFuture<>();
                owner = true;
            }
        }
        if (!owner) return join(future);
        try {
            boolean result = pollNow();
            // Not after stop(): it has told the PEP the stream is down.
            synchronized (pepGate) {
                if (running) notePep(pepStreamState);
            }
            future.complete(result);
            return result;
        } catch (RuntimeException err) {
            notePep(EventStream.DOWN);
            Caught.error(err);
            future.completeExceptionally(err);
            throw err;
        } catch (VirtualMachineError err) {
            // The receiver stops first, the PEP hears the stream is down, and every waiter
            // gets this error itself; only then is it logged.
            halt();
            future.completeExceptionally(err);
            Caught.error(err);
            throw err;
        } catch (Throwable err) {
            // Anything else a poll throws reaches every waiter as an error, and the stream is
            // reported down.
            notePep(EventStream.DOWN);
            Caught.error(err);
            GnapError wrapped = new GnapError("ssf", "the poll failed: " + err, err);
            future.completeExceptionally(wrapped);
            throw wrapped;
        } finally {
            // However the poll ended, no waiter is left without an answer.
            if (!future.isDone()) future.completeExceptionally(new GnapError("ssf", "the poll ended without a result"));
            synchronized (gate) {
                if (inflight == future) inflight = null;
            }
        }
    }

    private static boolean join(CompletableFuture<Boolean> future) {
        try {
            return future.get();
        } catch (ExecutionException err) {
            Caught.error(err);
            Throwable cause = err.getCause();
            if (cause instanceof RuntimeException runtime) throw runtime;
            if (cause instanceof Error error) throw error;
            throw new IllegalStateException(cause);
        } catch (InterruptedException err) {
            Caught.error(err);
            Thread.currentThread().interrupt();
            throw new GnapError("ssf", "the poll was interrupted");
        }
    }

    public void verify(String state) {
        Object endpoint = config == null ? null : config.get("verification_endpoint");
        if (!(endpoint instanceof String url)) throw new GnapError("ssf", "the transmitter publishes no verification_endpoint");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", stream.get("stream_id"));
        if (state != null && !state.isBlank()) body.put("state", state);
        int status = call("POST", url, body).status;
        if (status != 200 && status != 204) throw new GnapError("ssf", "verification answered " + status);
    }

    /** Marks the receiver stopped and the PEP's stream down: the first step after a VirtualMachineError. */
    private void halt() {
        synchronized (pepGate) {
            running = false;
            notePep(EventStream.DOWN);
        }
    }

    /** @return whether the receiver is started and its poll loop has not stopped */
    public boolean isRunning() {
        return running;
    }

    private void loop() {
        if (!running) return;
        long delay = pollIntervalMs;
        try {
            if (pollOnce()) delay = 0;
        } catch (VirtualMachineError err) {
            // The one kind the loop does not survive. halt() marks the receiver stopped and the
            // PEP's stream down (pollOnce has done so already for an error from a poll); the
            // error is rethrown, which ends this scheduled task, and nothing is scheduled again.
            halt();
            throw err;
        } catch (Throwable err) {
            Caught.warn(err);
            // A 401 the application was told about: its new credential is tried at
            // the normal interval, not after the failure back-off.
            // The failure back-off is at least a second, whatever the interval.
            delay = unauthorizedReported ? pollIntervalMs : Math.max(MIN_BACKOFF_MS, Math.min(pollIntervalMs * 4, 60_000));
        }
        unauthorizedReported = false;
        if (!running) return;
        synchronized (pepGate) {
            if (!running) return;
            if (scheduler == null || scheduler.isShutdown()) scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "gnap-ssf");
                thread.setDaemon(true);
                pollThread = thread;
                return thread;
            });
            try {
                timer = scheduler.schedule(this::loop, delay, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.RejectedExecutionException err) {
                // Only a scheduler stop() shut down: the loop has nothing left to do.
                Caught.warn(err);
            }
        }
    }

    private boolean pollNow() {
        applyRetries();
        String url = String.valueOf(delivery(stream).get("endpoint_url"));
        List<String> sentAck = new ArrayList<>(ack);
        Map<String, Object> sentErrs = new LinkedHashMap<>(errs);
        ack.clear();
        errs.clear();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("maxEvents", maxEvents);
        body.put("returnImmediately", true);
        if (!sentAck.isEmpty()) body.put("ack", sentAck);
        if (!sentErrs.isEmpty()) body.put("setErrs", sentErrs);
        Reply reply;
        try {
            reply = call("POST", url, body);
        } catch (Throwable err) {
            // Not delivered: the acknowledgements and errors go with the next poll.
            ack.addAll(0, sentAck);
            errs.putAll(sentErrs);
            throw err;
        }
        if (reply.status == 401 && onUnauthorized != null) unauthorizedReported = true;
        if (reply.status != 200) {
            ack.addAll(0, sentAck);
            errs.putAll(sentErrs);
            throw new GnapError("ssf", "the poll answered " + reply.status + ": " + Json.dumps(reply.body));
        }
        Map<String, Object> doc = Json.map(reply.body);
        if (doc == null) doc = Map.of();
        Map<String, Object> sets = Json.map(doc.get("sets"));
        if (sets == null) sets = Map.of();
        int progressed = 0;
        for (Map.Entry<String, Object> entry : sets.entrySet()) {
            String jti = entry.getKey();
            try {
                handle(jti, String.valueOf(entry.getValue()));
                ack.add(jti);
                progressed++;
                forgetRedelivery(jti);
            } catch (Redeliver later) {
                // A failure here, not a fault of the SET: answering it in
                // setErrs would make the transmitter drop it, and the
                // revocation would be lost. It is left neither acknowledged
                // nor refused, so it is delivered again, for at most
                // MAX_REDELIVERY_AGE_MS from its first failure.
                Caught.warn(later);
                FirstFailure failed = firstFailed(jti, later.unapplied);
                long first = failed.at();
                // A SET issued more than the bound ago is past it too, however
                // recently it first failed here: so one forgotten by both
                // bounded maps is not given a fresh window. Without an iat,
                // only the failure record counts.
                boolean old = later.issuedAtMs >= 0 && clock.getAsLong() - later.issuedAtMs > MAX_REDELIVERY_AGE_MS;
                if (!failed.exhausted() && !old) {
                    report("ssf: SET " + jti + " could not be applied here and is left for redelivery");
                    continue;
                }
                // Past the bound it is refused, so it stops coming back, and
                // its revocation is kept and retried at the polls that
                // follow. It reaches only sessions created by the earlier of
                // the SET's iat and its first failure here, plus the skew.
                // Of the sessions this process cannot open, the retry removes
                // only the sign-ins captured at the first failure.
                for (RevocationRetries.Retry retry : later.unapplied) {
                    RevocationRetries.Retry capture = retry;
                    for (RevocationRetries.Retry atFirst : failed.unapplied()) {
                        if (atFirst.key().equals(retry.key())) capture = atFirst;
                    }
                    retries.keep(new RevocationRetries.Retry(retry.eventType(), retry.subject(), jti, first,
                            withSkew(Math.min(first, retry.boundMs())), withMarkers(capture.captured()), capture.listed()));
                }
                report("ssf-redelivery-limit: SET " + jti + " could not be applied here for "
                        + (MAX_REDELIVERY_AGE_MS / 60_000) + " minutes and is refused; its revocation is kept and"
                        + " retried");
                Map<String, Object> problem = new LinkedHashMap<>();
                problem.put("err", "invalid_request");
                problem.put("description", "the receiver could not apply this event");
                errs.put(jti, problem);
                progressed++;
                forgetRedelivery(jti);
            } catch (Exception err) {
                Caught.warn(err);
                String code = err instanceof GnapError gnap && "signature".equals(gnap.code) ? "invalid_key" : "invalid_request";
                Map<String, Object> problem = new LinkedHashMap<>();
                problem.put("err", code);
                problem.put("description", String.valueOf(err.getMessage()));
                errs.put(jti, problem);
                progressed++;
            }
        }
        // A batch left entirely for redelivery made no progress: polling again
        // at once would fetch the same batch, so wait for the interval.
        if (!sets.isEmpty() && progressed == 0) return false;
        return Boolean.TRUE.equals(doc.get("moreAvailable"));
    }

    private void handle(String jti, String token) {
        Map<String, Object> verified;
        try {
            verified = Jws.verify(token, jwks(false));
        } catch (GnapError err) {
            if (!RETRY.matcher(String.valueOf(err.getMessage())).find()) throw err;
            verified = Jws.verify(token, jwks(true));
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> header = (Map<String, Object>) verified.get("header");
        @SuppressWarnings("unchecked")
        Map<String, Object> payload = (Map<String, Object>) verified.get("payload");
        if (header.get("typ") != null && !"secevent+jwt".equalsIgnoreCase(String.valueOf(header.get("typ")))) {
            throw new GnapError("validation", "the SET's typ is " + header.get("typ"));
        }
        if (!String.valueOf(config.get("issuer")).equals(payload.get("iss"))) {
            throw new GnapError("validation", "the SET was issued by " + payload.get("iss") + ", not " + config.get("issuer"));
        }
        List<String> want = strings(stream.get("aud"));
        List<String> aud = strings(payload.get("aud"));
        if (!want.isEmpty() && aud.stream().noneMatch(want::contains)) {
            throw new GnapError("validation", "the SET is for " + String.join(", ", aud) + ", not this stream");
        }
        if (payload.containsKey("jti") && payload.get("jti") != null && !jti.equals(String.valueOf(payload.get("jti")))) {
            throw new GnapError("validation", "the SET's jti is not the one it was delivered under");
        }
        Map<String, Object> events = Json.map(payload.get("events"));
        if (events == null || events.isEmpty()) throw new GnapError("validation", "the SET carries no events");
        // Ending is one pass that goes on past what it cannot do here. An
        // event whose sessions were not all ended (a store or key failure, or
        // a session sealed under a key this process does not have) leaves
        // the SET for redelivery once, at the end: see pollNow.
        List<RevocationRetries.Retry> unapplied = new ArrayList<>();
        RuntimeException firstFailure = null;
        long iatMs = iatBound(payload.get("iat"));
        for (Map.Entry<String, Object> entry : events.entrySet()) {
            String type = entry.getKey();
            Object subjectRaw = payload.get("sub_id");
            if (subjectRaw == null && entry.getValue() instanceof Map<?, ?> body) subjectRaw = body.get("subject");
            Map<String, String> subject = Events.subjectOf(subjectRaw, String.valueOf(config.get("issuer")));
            boolean ending = endOn.contains(type);
            RuntimeException failure = null;
            Found found;
            try {
                found = sessionsFor(type, subject);
            } catch (RuntimeException err) {
                Caught.warn(err);
                failure = err;
                found = Found.NONE;
            }
            List<String> sessions = found.ids;
            Event event = new Event(type, entry.getValue() == null ? Map.of() : entry.getValue(), subject, jti, sessions, ending && !sessions.isEmpty());
            if (ending) {
                Ended ended = endSessions(found, sessions, event);
                if (failure == null) failure = ended.failure();
                if (failure != null) {
                    unapplied.add(new RevocationRetries.Retry(type, subject, jti, clock.getAsLong(), iatMs, ended.unreadable(),
                            ended.listRead()));
                    if (firstFailure == null) firstFailure = failure;
                }
            }
            List<Consumer<Event>> both = new ArrayList<>();
            if (handlers.get(type) != null) both.addAll(handlers.get(type));
            if (handlers.get("*") != null) both.addAll(handlers.get("*"));
            for (Consumer<Event> handler : both) {
                try {
                    handler.accept(event);
                } catch (VirtualMachineError err) {
                    throw err;
                } catch (Throwable err) {
                    // As onEnd: logged, the SET still acknowledged, the next handler still called.
                    Caught.error(err);
                }
            }
        }
        if (!unapplied.isEmpty()) throw new Redeliver(firstFailure, unapplied, iatMs == Long.MAX_VALUE ? -1 : iatMs - 999);
    }

    /**
     * Ends {@code sessions} here: onEndSessions hears of every one before
     * any is removed, so a removal that fails part-way cannot leave one
     * ended in the index and unheard of by the application. A throw from
     * onEndSessions is logged and changes nothing else: the sessions are
     * still removed. Goes on past a session it cannot remove. Answers the
     * first failure, or null when every session named under
     * {@code found}'s name has been ended here; a session sealed under a
     * key this process does not have counts as one not ended.
     */
    private Ended endSessions(Found found, List<String> sessions, Event event) {
        return endSessions(found, sessions, List.of(), event, true);
    }

    /** What an ending pass left: its first failure, and the sessions under its names this process could not open. */
    private record Ended(RuntimeException failure, List<String[]> unreadable, boolean listRead) {}

    /**
     * The sessions under {@code found}'s names that this process cannot open,
     * each {localId, sign-in marker}; {@code read} false when a list itself
     * could not be read, so what it holds is not known.
     */
    private record Listing(List<String[]> unreadable, boolean read, RuntimeException failure) {}

    private Listing listUnreadable(Found found) {
        List<String[]> unreadable = new ArrayList<>();
        boolean read = true;
        RuntimeException failure = null;
        for (String[] name : found.names) {
            try {
                for (String[] one : index.unreadable(name[0], name[1])) {
                    if (one[0] == null) {
                        read = false;
                    } else {
                        unreadable.add(one);
                    }
                }
            } catch (RuntimeException err) {
                Caught.warn(err);
                read = false;
                if (failure == null) failure = err;
            }
        }
        return new Listing(unreadable, read, failure);
    }

    /**
     * The ending pass. {@code byMarker} are sessions this process cannot
     * open, each {localId, sign-in marker}, removed only while that sign-in
     * is still the one in the slot. With {@code unreadableFails}, a session
     * under the event's names that this process cannot open is a failure:
     * it is not deleted, and the SET stays for redelivery, so an owner whose
     * session cannot be read yet is found again then.
     */
    private Ended endSessions(Found found, List<String> sessions, List<String[]> byMarker, Event event, boolean unreadableFails) {
        SessionIndex.Index index = this.index;
        Listing listing = listUnreadable(found);
        RuntimeException failure = listing.failure();
        List<String[]> unreadable = listing.unreadable();
        if (unreadableFails && failure == null && (!unreadable.isEmpty() || !listing.read())) {
            failure = new GnapError("cache", "session(s) are sealed under a key this process does not have");
        }
        List<String> told = new ArrayList<>(sessions);
        for (String[] one : byMarker) if (!told.contains(one[0])) told.add(one[0]);
        if (told.isEmpty()) return new Ended(failure, unreadable, listing.read());
        try {
            onEnd.accept(told, event);
        } catch (VirtualMachineError err) {
            throw err;
        } catch (Throwable err) {
            // The application's fault, not the SET's: it is logged and the SET is
            // still acknowledged. A VirtualMachineError fails the poll instead.
            Caught.error(err);
            report("ssf: onEndSessions threw for " + event.type + " (SET " + event.jti + " is still acknowledged): " + err);
            event.ended = false;
        }
        List<SessionIndex.Tracked> gone = new ArrayList<>();
        synchronized (index) {
            for (String localId : sessions) {
                try {
                    SessionIndex.Tracked one = index.get(localId);
                    index.remove(localId);
                    if (one != null) gone.add(one);
                } catch (RuntimeException err) {
                    // The next one is still removed.
                    Caught.warn(err);
                    if (failure == null) failure = err;
                }
            }
        }
        for (String[] one : byMarker) {
            try {
                index.removeIfMarker(one[0], one[1]);
            } catch (RuntimeException err) {
                Caught.warn(err);
                if (failure == null) failure = err;
            }
        }
        for (SessionIndex.Tracked one : gone) subjectGone(one);
        return new Ended(failure, unreadable, listing.read());
    }

    /** How long a SET that cannot be applied here is left for redelivery, from its first failure, before it is refused. */
    public static final long MAX_REDELIVERY_AGE_MS = 15 * 60_000L;
    /** How far the transmitter's clock may be ahead of this one when a revocation is applied late. */
    public static final long REVOCATION_SKEW_MS = 60_000L;
    /** How many SETs' first failures are remembered; package-private so a test can make it small. */
    int redeliveriesRemembered = 10_000;
    /** jti to when it first failed here, and what it could not apply then; bounded, oldest first. */
    private final LinkedHashMap<String, FirstFailure> redeliveries = new LinkedHashMap<>();
    /**
     * The SETs dropped from {@link #redeliveries} to keep it bounded, with
     * when they first failed: one of them is past the bound when it comes
     * again, never given a fresh window. Bounded the same way.
     */
    private final LinkedHashMap<String, FirstFailure> evicted = new LinkedHashMap<>();

    /**
     * When a SET first failed here, whether it is past the redelivery bound,
     * and the revocations it could not apply at that first failure (with
     * the sign-ins it could not open then).
     */
    private record FirstFailure(long at, boolean exhausted, List<RevocationRetries.Retry> unapplied) {}
    private volatile java.util.function.LongSupplier clock = System::currentTimeMillis;
    private final RevocationRetries retries = new RevocationRetries(() -> clock.getAsLong(), this::report);

    /** For tests: the clock the redelivery bound and the retry list are measured with. */
    void clock(java.util.function.LongSupplier clock) { this.clock = clock; }

    /** How many revocations wait to be applied again. */
    public int retriesPending() {
        return retries.size();
    }

    /**
     * When a SET first failed here, recorded now when it had not, and
     * whether it is past the bound: {@link #MAX_REDELIVERY_AGE_MS} since,
     * or dropped from the bounded map meanwhile.
     */
    private FirstFailure firstFailed(String jti, List<RevocationRetries.Retry> unapplied) {
        long now = clock.getAsLong();
        synchronized (redeliveries) {
            FirstFailure dropped = evicted.get(jti);
            if (dropped != null) return new FirstFailure(dropped.at(), true, dropped.unapplied());
            FirstFailure first = redeliveries.putIfAbsent(jti, new FirstFailure(now, false, List.copyOf(unapplied)));
            if (first != null) {
                // A delivery that reads a list the first failure could not
                // becomes the capture for it.
                List<RevocationRetries.Retry> kept = new ArrayList<>(first.unapplied());
                boolean changed = false;
                for (RevocationRetries.Retry delivered : unapplied) {
                    if (!delivered.listed()) continue;
                    for (int i = 0; i < kept.size(); i++) {
                        if (kept.get(i).key().equals(delivered.key()) && !kept.get(i).listed()) {
                            kept.set(i, kept.get(i).capturedAs(delivered.captured()));
                            changed = true;
                        }
                    }
                }
                if (changed) {
                    first = new FirstFailure(first.at(), false, List.copyOf(kept));
                    redeliveries.put(jti, first);
                }
            }
            while (redeliveries.size() > redeliveriesRemembered) {
                Map.Entry<String, FirstFailure> oldest = redeliveries.entrySet().iterator().next();
                redeliveries.remove(oldest.getKey());
                evicted.put(oldest.getKey(), oldest.getValue());
            }
            while (evicted.size() > redeliveriesRemembered) evicted.remove(evicted.keySet().iterator().next());
            FirstFailure at = first == null ? new FirstFailure(now, false, List.copyOf(unapplied)) : first;
            return new FirstFailure(at.at(), now - at.at() >= MAX_REDELIVERY_AGE_MS, at.unapplied());
        }
    }

    private void forgetRedelivery(String jti) {
        synchronized (redeliveries) {
            redeliveries.remove(jti);
            evicted.remove(jti);
        }
    }

    /** The end of the SET's {@code iat} second in milliseconds, or the largest value when it has none. */
    private static long iatBound(Object iat) {
        // An iat of 0 or less is no iat.
        if (!(iat instanceof Number seconds) || seconds.longValue() <= 0) return Long.MAX_VALUE;
        try {
            return Math.addExact(Math.multiplyExact(Math.max(0, seconds.longValue()), 1000L), 999L);
        } catch (ArithmeticException overflow) {
            Caught.warn(overflow);
            return Long.MAX_VALUE;
        }
    }

    /** A time plus the allowed skew, clamped. */
    private static long withSkew(long millis) {
        try {
            return Math.addExact(millis, REVOCATION_SKEW_MS);
        } catch (ArithmeticException overflow) {
            Caught.warn(overflow);
            return Long.MAX_VALUE;
        }
    }

    /**
     * Applies one revocation kept for retry: it ends the sessions created at
     * or before its bound (a session whose creation time is unknown counts
     * as covered), and answers whether every session under its name was
     * ended here.
     */
    private RevocationRetries.Retry applyRetry(RevocationRetries.Retry retry) {
        Found found = sessionsFor(retry.eventType(), retry.subject());
        SessionIndex.Index index = this.index;
        List<String> covered = new ArrayList<>();
        for (String localId : found.ids) {
            Long created;
            try {
                created = index.createdAt(localId);
            } catch (RuntimeException err) {
                Caught.warn(err);
                created = null;
            }
            if (created == null || created <= retry.boundMs()) covered.add(localId);
        }
        RevocationRetries.Retry current = retry;
        if (!retry.listed()) {
            // Nothing was captured: the subject's list could not be read.
            // The first listing that can be read is the capture.
            Listing listing = listUnreadable(found);
            if (!listing.read()) {
                Event event = new Event(retry.eventType(), Map.of(), retry.subject(), retry.jti(), covered, !covered.isEmpty());
                endSessions(found, covered, List.of(), event, false);
                return retry;
            }
            current = retry.capturedAs(withMarkers(listing.unreadable()));
        }
        // Of the sessions this process cannot open, only the sign-ins
        // captured, still in their slots: a newer sign-in in the same slot,
        // or one listed after the capture, is kept, and is not a failure.
        List<String[]> byMarker = new ArrayList<>();
        for (String[] one : current.captured()) {
            if (one[0] == null || one[1] == null) continue;
            String now;
            try {
                now = index.markerOf(one[0]);
            } catch (RuntimeException err) {
                Caught.warn(err);
                return current;
            }
            if (one[1].equals(now)) byMarker.add(one);
        }
        List<String> named = new ArrayList<>(covered);
        for (String[] one : byMarker) if (!named.contains(one[0])) named.add(one[0]);
        Event event = new Event(retry.eventType(), Map.of(), retry.subject(), retry.jti(), named, !named.isEmpty());
        RuntimeException failure = endSessions(found, covered, byMarker, event, false).failure();
        if (failure != null) {
            Caught.warn(failure);
            return current;
        }
        report("ssf: a revocation (" + retry.eventType() + ") kept for retry is applied");
        return null;
    }

    /**
     * The captured sessions that carry a sign-in marker. One written without
     * a marker cannot be matched, so it is not captured (it is kept); that is
     * logged once for the capture.
     */
    private List<String[]> withMarkers(List<String[]> captured) {
        List<String[]> out = new ArrayList<>();
        int skipped = 0;
        for (String[] one : captured) {
            if (one[0] != null && one[1] != null) {
                out.add(one);
            } else {
                skipped++;
            }
        }
        if (skipped > 0) {
            report("ssf: " + skipped + " session(s) this process cannot open carry no sign-in marker; a late revocation keeps them");
        }
        return out;
    }

    private void applyRetries() {
        try {
            retries.attempt(index.absoluteLifetimeMs(), this::applyRetry);
        } catch (RuntimeException err) {
            Caught.warn(err);
        }
    }

    /** A verified SET that could not be applied here yet: neither acknowledged nor refused. */
    static final class Redeliver extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final transient List<RevocationRetries.Retry> unapplied;
        /** The SET's {@code iat} in milliseconds, or -1 when it has none. */
        final long issuedAtMs;

        Redeliver(Throwable cause, List<RevocationRetries.Retry> unapplied, long issuedAtMs) {
            super("left for redelivery", cause);
            this.unapplied = unapplied;
            this.issuedAtMs = issuedAtMs;
        }
    }

    /** The sessions a lookup found, and the name it looked them up under. */
    /** The sessions a lookup found, and the names ({namespace, value}) it looked them up under. */
    private record Found(List<String> ids, List<String[]> names) {
        static final Found NONE = new Found(List.of(), List.of());

        static Found under(List<String> ids, String namespace, String value) {
            return new Found(ids, List.<String[]>of(new String[] {namespace, value}));
        }
    }

    private Found sessionsFor(String type, Map<String, String> subject) {
        if (Events.VERIFICATION.equals(type) || Events.STREAM_UPDATED.equals(type)) return Found.NONE;
        // Only CAEP session-revoked is about one provider session. Any other
        // event is about the account: it ends every session of the person,
        // whatever session the subject also names.
        String idpSession = subject.get("idp_session");
        if (idpSession != null && Events.SESSION_REVOKED.equals(type)) {
            return Found.under(index.byIdpSession(idpSession), SessionIndex.SID, idpSession);
        }
        if (subject.get("person") != null) return Found.under(index.byPerson(subject.get("person")), SessionIndex.PERSON, subject.get("person"));
        if (subject.get("email") != null) {
            String email = subject.get("email").toLowerCase(java.util.Locale.ROOT);
            return Found.under(index.byEmail(email), SessionIndex.EMAIL, email);
        }
        if (idpSession != null) return ownersOf(idpSession);
        return Found.NONE;
    }

    /**
     * An account-wide event whose subject names only a provider session:
     * every session of the people who own that session's sessions, and the
     * session's own sessions when no owner is found.
     */
    private Found ownersOf(String idpSession) {
        List<String> bySid = index.byIdpSession(idpSession);
        LinkedHashSet<String> ids = new LinkedHashSet<>(bySid);
        List<String[]> names = new ArrayList<>();
        names.add(new String[] {SessionIndex.SID, idpSession});
        Set<String> owners = new LinkedHashSet<>();
        for (String localId : bySid) {
            SessionIndex.Tracked one = index.get(localId);
            if (one == null) continue;
            if (one.person != null && !one.person.isBlank()) {
                if (owners.add("p\n" + one.person)) {
                    names.add(new String[] {SessionIndex.PERSON, one.person});
                    ids.addAll(index.byPerson(one.person));
                }
            } else if (one.email != null) {
                if (owners.add("e\n" + one.email)) {
                    names.add(new String[] {SessionIndex.EMAIL, one.email});
                    ids.addAll(index.byEmail(one.email));
                }
            }
        }
        return new Found(new ArrayList<>(ids), names);
    }

    private Map<String, Object> discover() {
        List<String> urls = Discovery.wellKnown(transmitter, "ssf-configuration");
        GnapError last = new GnapError("ssf", "no transmitter configuration at " + String.join(" or ", urls));
        for (String url : urls) {
            Reply reply = call("GET", url, null);
            Map<String, Object> doc = Json.map(reply.body);
            if (reply.status == 404 && !url.equals(urls.get(urls.size() - 1))) continue;
            if (reply.status != 200 || doc == null || doc.get("configuration_endpoint") == null || doc.get("jwks_uri") == null) {
                last = new GnapError("ssf", url + " answered " + reply.status + " without a usable transmitter configuration");
                continue;
            }
            List<Object> methods = Json.list(doc.get("delivery_methods_supported"));
            if (methods != null && !methods.contains(POLL)) throw new GnapError("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
            return doc;
        }
        throw last;
    }

    private List<Map<String, Object>> jwks(boolean force) {
        if (!force && !keys.isEmpty() && System.currentTimeMillis() - keysAt < 3_600_000) return keys;
        Reply reply = call("GET", String.valueOf(config.get("jwks_uri")), null);
        Map<String, Object> doc = Json.map(reply.body);
        List<Object> list = doc == null ? null : Json.list(doc.get("keys"));
        if (reply.status != 200 || list == null) throw new GnapError("ssf", "the transmitter's JWKS answered " + reply.status);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object item : list) {
            Map<String, Object> key = Json.map(item);
            if (key != null) out.add(key);
        }
        keys = out;
        keysAt = System.currentTimeMillis();
        return keys;
    }

    private Map<String, Object> ensureStream() {
        String endpoint = String.valueOf(config.get("configuration_endpoint"));
        Reply listed = call("GET", endpoint, null);
        if (listed.status == 200) {
            List<Object> all = Json.list(listed.body);
            if (all == null && listed.body != null) all = List.of(listed.body);
            if (all != null) {
                for (Object item : all) {
                    Map<String, Object> one = Json.map(item);
                    if (one != null && POLL.equals(delivery(one).get("method")) && one.get("stream_id") != null) {
                        return withRequestedEvents(one, endpoint);
                    }
                }
            }
        } else if (listed.status != 404) {
            throw new GnapError("ssf", "listing the streams at " + endpoint + " answered " + listed.status);
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("delivery", Json.obj("method", POLL));
        payload.put("events_requested", eventsRequested);
        if (description != null) payload.put("description", description);
        Reply created = call("POST", endpoint, payload);
        Map<String, Object> doc = Json.map(created.body);
        if ((created.status != 200 && created.status != 201) || doc == null || doc.get("stream_id") == null) {
            throw new GnapError("ssf", "creating a stream at " + endpoint + " answered " + created.status);
        }
        return doc;
    }

    private Reply call(String method, String url, Object body) {
        String text = body == null ? null : Json.dumps(body);
        Map<String, String> extra = new LinkedHashMap<>();
        if (headers != null) {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("method", method);
            request.put("url", url);
            if (text != null) request.put("body", text);
            Map<String, String> signed = headers.apply(request);
            if (signed != null) extra.putAll(signed);
        }
        extra.putIfAbsent("accept", "application/json");
        if (text != null) extra.putIfAbsent("content-type", "application/json");
        Http.Answer answer = Http.send(url, method, extra, text, tls, "ssf");
        Consumer<Unauthorized> told = onUnauthorized;
        if (answer.status == 401 && told != null) {
            String authorization = null;
            for (Map.Entry<String, String> header : extra.entrySet()) {
                if ("authorization".equalsIgnoreCase(header.getKey())) authorization = header.getValue();
            }
            try {
                told.accept(new Unauthorized(answer.status, method, url, authorization));
            } catch (VirtualMachineError err) {
                throw err;
            } catch (Throwable err) {
                Caught.warn(err);
            }
        }
        Object parsed = null;
        if (answer.body != null && !answer.body.isEmpty()) {
            try { parsed = Json.parse(answer.body); } catch (Exception err) {
                Caught.error(err);
                parsed = answer.body;
            }
        }
        return new Reply(answer.status, parsed);
    }

    private static Map<String, Object> delivery(Map<String, Object> stream) {
        Map<String, Object> delivery = stream == null ? null : Json.map(stream.get("delivery"));
        return delivery == null ? Map.of() : delivery;
    }

    private static List<String> strings(Object value) {
        if (value instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object item : list) out.add(String.valueOf(item));
            return out;
        }
        if (value == null) return List.of();
        return List.of(String.valueOf(value));
    }

    public static final class Event {
        public final String type;
        public final Object payload;
        public final Map<String, String> subject;
        public final String jti;
        public final List<String> sessions;
        public boolean ended;

        public Event(String type, Object payload, Map<String, String> subject, String jti, List<String> sessions, boolean ended) {
            this.type = type;
            this.payload = payload;
            this.subject = subject;
            this.jti = jti;
            this.sessions = sessions;
            this.ended = ended;
        }
    }

    private record Reply(int status, Object body) {}

    private void notePep(EventStream state) {
        if (pep == null || state == null) return;
        try {
            pep.setEventStream(state);
        } catch (RuntimeException err) {
            Caught.warn(err);
        }
    }

    /** True or false when {@code name} is an array; null when it is absent or not an array. */
    private static Boolean carries(Map<String, Object> stream, String name) {
        List<Object> list = Json.list(stream == null ? null : stream.get(name));
        if (list == null) return null;
        for (Object item : list) {
            if (Pep.POLICIES_CHANGED_EVENT.equals(item instanceof String text ? text : null)) return true;
        }
        return false;
    }

    private Map<String, Object> subjectOf(SessionIndex.Tracked session) {
        if (session.person != null && !session.person.isBlank()) {
            Object issuer = config == null ? null : config.get("issuer");
            if (!(issuer instanceof String iss) || iss.isBlank()) return null;
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("format", "iss_sub");
            subject.put("iss", iss);
            subject.put("sub", session.person);
            return subject;
        }
        if (session.email != null && !session.email.isBlank()) {
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("format", "email");
            subject.put("email", session.email.toLowerCase(Locale.ROOT));
            return subject;
        }
        return null;
    }

    private String[] subjectEndpoint(String name) {
        if (config == null || stream == null) return null;
        Object endpoint = config.get(name);
        Object streamId = stream.get("stream_id");
        if (!(endpoint instanceof String url) || url.isEmpty()) return null;
        if (!(streamId instanceof String id) || id.isEmpty()) return null;
        return new String[] {url, id};
    }

    private void subjectAdded(SessionIndex.Tracked session) {
        if (!addSubjects) return;
        Map<String, Object> subject = subjectOf(session);
        if (subject == null) return;
        addSubject(subject, "a signed-in person");
    }

    private void addSubject(Map<String, Object> subject, String what) {
        String[] where = subjectEndpoint("add_subject_endpoint");
        if (where == null) return;
        String key = Json.dumps(subject);
        String line;
        // One lock across the check, the call and the record: a concurrent
        // Remove Subject for the same person cannot interleave with this one.
        synchronized (added) {
            if (added.contains(key)) return;
            String format = subject.get("format") instanceof String text ? text : "";
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("stream_id", where[1]);
            body.put("subject", subject);
            body.put("verified", true);
            try {
                Reply reply = call("POST", where[0], body);
                if (reply.status == 200 || reply.status == 201 || reply.status == 204) {
                    added.add(key);
                    return;
                }
                line = "ssf: Add Subject (" + format + ") for " + what + " on stream " + where[1] + " answered " + reply.status + ": " + clip(reply.body);
            } catch (RuntimeException err) {
                Caught.warn(err);
                line = "ssf: Add Subject (" + format + ") for " + what + " on stream " + where[1] + " failed: " + err.getMessage();
            }
        }
        report(line);
    }

    private void subjectGone(SessionIndex.Tracked session) {
        if (!addSubjects) return;
        Map<String, Object> subject = subjectOf(session);
        if (subject == null) return;
        String key = Json.dumps(subject);
        String line;
        // The same lock as Add Subject, held across the index check, the call
        // and the record. A session of this person tracked while it is held
        // waits here, and then adds the subject back. Lock order: added, then
        // index; nothing takes them the other way round.
        synchronized (added) {
            if (!added.contains(key)) return;
            // Another session of the same subject keeps it: found by the
            // index's own lookup, so a shared store answers for every process.
            SessionIndex.Index index = this.index;
            List<String> remaining;
            synchronized (index) {
                remaining = session.person != null && !session.person.isBlank()
                        ? index.byPerson(session.person)
                        : index.byEmail(session.email);
            }
            for (String otherId : remaining) {
                SessionIndex.Tracked other = index.get(otherId);
                Map<String, Object> theirs = other == null ? null : subjectOf(other);
                if (theirs != null && key.equals(Json.dumps(theirs))) return;
            }
            added.remove(key);
            String[] where = subjectEndpoint("remove_subject_endpoint");
            if (where == null) return;
            String format = subject.get("format") instanceof String text ? text : "";
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("stream_id", where[1]);
            body.put("subject", subject);
            try {
                Reply reply = call("POST", where[0], body);
                if (reply.status == 200 || reply.status == 204) return;
                line = "ssf: Remove Subject (" + format + ") for a signed-out person on stream " + where[1] + " answered " + reply.status + ": " + clip(reply.body);
            } catch (RuntimeException err) {
                Caught.warn(err);
                line = "ssf: Remove Subject (" + format + ") for a signed-out person on stream " + where[1] + " failed: " + err.getMessage();
            }
        }
        report(line);
    }

    /**
     * A reused stream can predate an event type this receiver asks for now.
     * PATCH merges the missing types. A refusal is reported and the stream
     * is kept; the receiver still starts.
     */
    private Map<String, Object> withRequestedEvents(Map<String, Object> stream, String endpoint) {
        List<String> requested = stringList(stream.get("events_requested"));
        if (requested == null) requested = stringList(stream.get("events_delivered"));
        if (requested == null) return stream;
        List<String> missing = new ArrayList<>();
        for (String event : eventsRequested) if (!requested.contains(event)) missing.add(event);
        if (missing.isEmpty()) return stream;
        String streamId = stream.get("stream_id") instanceof String id ? id : "";
        List<String> merged = new ArrayList<>(requested);
        merged.addAll(missing);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", streamId);
        body.put("events_requested", merged);
        String line;
        try {
            Reply reply = call("PATCH", endpoint, body);
            Map<String, Object> updated = Json.map(reply.body);
            if (reply.status == 200 && updated != null && streamId.equals(updated.get("stream_id"))) {
                if (!updated.containsKey("delivery") && stream.get("delivery") != null) updated.put("delivery", stream.get("delivery"));
                return updated;
            }
            line = "ssf: adding " + String.join(", ", missing) + " to stream " + streamId + " answered " + reply.status + ": " + clip(reply.body);
        } catch (RuntimeException err) {
            Caught.warn(err);
            line = "ssf: adding " + String.join(", ", missing) + " to stream " + streamId + " failed: " + err.getMessage();
        }
        report(line);
        return stream;
    }

    private void report(String line) {
        if (onError != null) {
            try {
                onError.accept(line);
            } catch (RuntimeException err) {
                Caught.error(err);
            }
            return;
        }
        System.out.println(line);
    }

    private static String clip(Object body) {
        String text = body == null ? "" : body instanceof String value ? value : Json.dumps(body);
        return text.length() > 300 ? text.substring(0, 300) : text;
    }

    /** The strings of a JSON array, or null when the value is not an array. */
    private static List<String> stringList(Object value) {
        List<Object> list = Json.list(value);
        if (list == null) return null;
        List<String> out = new ArrayList<>();
        for (Object item : list) if (item instanceof String text) out.add(text);
        return out;
    }
}
