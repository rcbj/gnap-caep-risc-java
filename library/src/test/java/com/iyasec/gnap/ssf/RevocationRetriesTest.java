// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The receiver's bounds on what it keeps for a revocation it could not apply here. */
class RevocationRetriesTest {
    private static RevocationRetries.Retry retry(int n, long since) {
        return new RevocationRetries.Retry(Events.ACCOUNT_DISABLED, Map.of("person", "p-" + n), "jti-" + n, since, since, List.of(), true);
    }

    @Test
    void theRetryListKeepsTenThousandAndDropsTheOldestOutLoud() {
        List<String> logged = new ArrayList<>();
        RevocationRetries retries = new RevocationRetries(() -> 0L, logged::add);
        assertEquals(10_000, RevocationRetries.MAX);
        for (int n = 0; n < RevocationRetries.MAX; n++) retries.keep(retry(n, 0));
        assertEquals(RevocationRetries.MAX, retries.size());
        assertTrue(logged.isEmpty());
        retries.keep(retry(RevocationRetries.MAX, 0));
        assertEquals(RevocationRetries.MAX, retries.size(), "still at the cap");
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).startsWith("ssf-retry-limit:"), logged.get(0));
        // The oldest (p-0) went; every other entry, and the newest, are tried.
        List<String> tried = new ArrayList<>();
        for (int poll = 0; poll < RevocationRetries.MAX / RevocationRetries.BATCH; poll++) {
            retries.apply(Long.MAX_VALUE, one -> {
                tried.add(one.subject().get("person"));
                return true;
            });
        }
        assertEquals(RevocationRetries.MAX, tried.size());
        assertFalse(tried.contains("p-0"), "the oldest was dropped");
        assertTrue(tried.contains("p-" + RevocationRetries.MAX));
        assertEquals(0, retries.size());
    }

    @Test
    void aPollTriesAtMostAHundredAndTheHundredAndFirstGoesNext() {
        RevocationRetries retries = new RevocationRetries(() -> 0L, line -> { });
        assertEquals(100, RevocationRetries.BATCH);
        for (int n = 0; n < 150; n++) retries.keep(retry(n, 0));
        List<String> first = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            first.add(one.subject().get("person"));
            return false;
        });
        assertEquals(RevocationRetries.BATCH, first.size());
        assertEquals("p-0", first.get(0));
        assertEquals("p-99", first.get(99));
        List<String> second = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            second.add(one.subject().get("person"));
            return false;
        });
        assertEquals("p-100", second.get(0), "the 101st is tried at the next poll");
        assertEquals("p-149", second.get(49));
        assertEquals("p-0", second.get(50), "then the front again, in turn");
        assertEquals(150, retries.size(), "none applied, none lost");
    }

    @Test
    void aPollStopsAfterTwoSecondsOnItsClock() {
        AtomicLong now = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(now::get, line -> { });
        assertEquals(2_000, RevocationRetries.BUDGET_MS);
        for (int n = 0; n < 10; n++) retries.keep(retry(n, now.get()));
        List<String> tried = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            tried.add(one.subject().get("person"));
            now.addAndGet(500);
            return false;
        });
        assertEquals(List.of("p-0", "p-1", "p-2", "p-3"), tried, "2 s at 500 ms each");
        tried.clear();
        retries.apply(Long.MAX_VALUE, one -> {
            tried.add(one.subject().get("person"));
            now.addAndGet(500);
            return false;
        });
        assertEquals("p-4", tried.get(0), "the next poll goes on from where the budget stopped");
    }

    private static List<String[]> sessions(String prefix, int count) {
        List<String[]> out = new ArrayList<>();
        for (int n = 0; n < count; n++) out.add(new String[] {prefix + n, "m-" + prefix + n});
        return out;
    }

    @Test
    void aCaptureHoldsAtMostAThousandSessions() {
        assertEquals(1_000, RevocationRetries.MAX_CAPTURED);
        RevocationRetries.Retry big = new RevocationRetries.Retry(Events.ACCOUNT_DISABLED, Map.of("person", "ada"), "j", 0, 0,
                sessions("a-", 1_500), true);
        assertEquals(1_000, big.captured().size(), "one beyond the cap is not captured, so it is kept");
        assertEquals("a-999", big.captured().get(999)[0]);
        RevocationRetries.Retry one = new RevocationRetries.Retry(Events.ACCOUNT_DISABLED, Map.of("person", "ada"), "j", 0, 0,
                sessions("b-", 800), true);
        RevocationRetries.Retry two = new RevocationRetries.Retry(Events.ACCOUNT_DISABLED, Map.of("person", "ada"), "j", 0, 0,
                sessions("c-", 800), true);
        assertEquals(1_000, one.merged(two).captured().size(), "a merge stays at the cap");
        assertEquals(1_000, one.capturedAs(sessions("d-", 800)).captured().size(), "and so does a capture added to one");
    }

    @Test
    void aCaptureTakenOnAMergedRetryKeepsWhatItHeld() {
        RevocationRetries.Retry unread = new RevocationRetries.Retry(Events.ACCOUNT_DISABLED, Map.of("person", "ada"), "j", 0, 0,
                List.<String[]>of(new String[] {"s-1", "m-1"}), false);
        RevocationRetries.Retry now = unread.capturedAs(List.<String[]>of(new String[] {"s-2", "m-2"}, new String[] {"s-1", "m-1"}));
        assertTrue(now.listed());
        assertEquals(2, now.captured().size());
        assertEquals("s-1", now.captured().get(0)[0]);
        assertEquals("s-2", now.captured().get(1)[0]);
    }

    @Test
    void sessionsWithoutAMarkerAreLeftOutOfACaptureAndLoggedOnce() throws Exception {
        SignalsReceiver receiver = new SignalsReceiver("https://transmitter.example", (ids, event) -> { }, Map.of(), null, 60_000L);
        List<String> logged = new ArrayList<>();
        receiver.setOnError(logged::add);
        Method withMarkers = SignalsReceiver.class.getDeclaredMethod("withMarkers", List.class);
        withMarkers.setAccessible(true);
        List<String[]> captured = List.of(new String[] {"s-1", null}, new String[] {"s-2", "m-2"}, new String[] {"s-3", null});
        @SuppressWarnings("unchecked")
        List<String[]> kept = (List<String[]>) withMarkers.invoke(receiver, captured);
        assertEquals(1, kept.size());
        assertEquals("s-2", kept.get(0)[0]);
        assertEquals(1, logged.size(), String.valueOf(logged));
        assertTrue(logged.get(0).contains("2 session(s)"), logged.get(0));
        logged.clear();
        withMarkers.invoke(receiver, List.<String[]>of(new String[] {"s-4", "m-4"}));
        assertTrue(logged.isEmpty(), "nothing to say when every one has a marker");
    }

    @Test
    void anIatOfZeroOrLessIsNoIat() throws Exception {
        Method iatBound = SignalsReceiver.class.getDeclaredMethod("iatBound", Object.class);
        iatBound.setAccessible(true);
        assertEquals(Long.MAX_VALUE, iatBound.invoke(null, 0L));
        assertEquals(Long.MAX_VALUE, iatBound.invoke(null, -5L));
        assertEquals(Long.MAX_VALUE, iatBound.invoke(null, "1700000000"));
        assertEquals(10_999L, iatBound.invoke(null, 10L));
    }

    @Test
    void anErrorWhileApplyingARetryDoesNotLoseIt() {
        RevocationRetries retries = new RevocationRetries(() -> 0L, line -> { });
        retries.keep(retry(0, 0));
        org.junit.jupiter.api.Assertions.assertThrows(StackOverflowError.class,
                () -> retries.apply(Long.MAX_VALUE, one -> {
                    throw new StackOverflowError("an Error, not an exception");
                }));
        assertEquals(1, retries.size(), "the entry is put back");
        List<String> tried = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> tried.add(one.subject().get("person")));
        assertEquals(List.of("p-0"), tried);
        assertEquals(0, retries.size());
    }

    @Test
    void aPollThatRunsOutOfBudgetSaysSoOnce() {
        List<String> logged = new ArrayList<>();
        RevocationRetries retries = new RevocationRetries(() -> 0L, logged::add);
        for (int n = 0; n < 250; n++) retries.keep(retry(n, 0));
        retries.apply(Long.MAX_VALUE, one -> false);
        assertEquals(1, logged.size(), String.valueOf(logged));
        assertTrue(logged.get(0).startsWith("ssf-retry-budget: 100 of 250"), logged.get(0));
        logged.clear();
        RevocationRetries few = new RevocationRetries(() -> 0L, logged::add);
        for (int n = 0; n < 5; n++) few.keep(retry(n, 0));
        few.apply(Long.MAX_VALUE, one -> false);
        assertTrue(logged.isEmpty(), "a list tried whole is not reported");
    }

    private static long firstAt(Object failure) throws Exception {
        Method at = failure.getClass().getDeclaredMethod("at");
        at.setAccessible(true);
        return (Long) at.invoke(failure);
    }

    private static boolean exhausted(Object failure) throws Exception {
        Method exhausted = failure.getClass().getDeclaredMethod("exhausted");
        exhausted.setAccessible(true);
        return (Boolean) exhausted.invoke(failure);
    }

    @Test
    void theFirstFailureMapKeepsTenThousandSetsAndAnEvictedOneIsPastTheBound() throws Exception {
        SignalsReceiver receiver = new SignalsReceiver("https://transmitter.example", (ids, event) -> { }, Map.of(), null, 60_000L);
        assertEquals(10_000, receiver.redeliveriesRemembered);
        AtomicLong now = new AtomicLong(5_000);
        receiver.clock(now::get);
        Method firstFailed = SignalsReceiver.class.getDeclaredMethod("firstFailed", String.class, List.class);
        firstFailed.setAccessible(true);
        Field field = SignalsReceiver.class.getDeclaredField("redeliveries");
        field.setAccessible(true);
        Map<?, ?> redeliveries = (Map<?, ?>) field.get(receiver);
        assertEquals(5_000L, firstAt(firstFailed.invoke(receiver, "jti-0", List.of())));
        now.set(6_000);
        Object again = firstFailed.invoke(receiver, "jti-0", List.of());
        assertEquals(5_000L, firstAt(again), "a later failure keeps the first time");
        assertFalse(exhausted(again));
        for (int n = 1; n < 10_000; n++) firstFailed.invoke(receiver, "jti-" + n, List.of());
        assertEquals(10_000, redeliveries.size());
        assertTrue(redeliveries.containsKey("jti-0"));
        firstFailed.invoke(receiver, "jti-10000", List.of());
        assertEquals(10_000, redeliveries.size(), "still at the cap");
        assertFalse(redeliveries.containsKey("jti-0"), "the oldest is dropped");
        assertTrue(redeliveries.containsKey("jti-10000"));
        Object evicted = firstFailed.invoke(receiver, "jti-0", List.of());
        assertTrue(exhausted(evicted), "an evicted SET is past the bound, not given a fresh window");
        assertEquals(5_000L, firstAt(evicted));
    }
}
