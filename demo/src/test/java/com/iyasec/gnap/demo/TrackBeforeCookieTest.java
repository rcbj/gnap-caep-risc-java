// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.demo;

import com.iyasec.gnap.GnapClient;
import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Subject;
import com.iyasec.gnap.ssf.SessionIndex;
import com.iyasec.gnap.ssf.SessionStore;
import com.iyasec.gnap.ssf.SignalsReceiver;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A sign-in is tracked for Shared Signals before its session cookie is
 * issued: one that cannot be tracked is ended and the sign-in fails.
 */
class TrackBeforeCookieTest {
    @Test
    void aSignInThatCannotBeTrackedIsEndedAndOneThatCanIsKept() throws Exception {
        Field field = Demo.class.getDeclaredField("receiver");
        field.setAccessible(true);
        Object saved = field.get(null);
        SessionStore.Memory inner = new SessionStore.Memory();
        boolean[] refuse = {true};
        SessionStore store = new SessionStore() {
            @Override public String get(String key) { return inner.get(key); }
            @Override public void put(String key, String value) { inner.put(key, value); }
            @Override public void remove(String key) { inner.remove(key); }
            @Override public List<String> keys(String prefix) { return inner.keys(prefix); }
            @Override public boolean compareAndSet(String key, String expected, String next) {
                return !refuse[0] && inner.compareAndSet(key, expected, next);
            }
        };
        SignalsReceiver tracking = new SignalsReceiver("https://transmitter.example", (ids, event) -> { }, Map.of(), null, 60_000L);
        tracking.useSessionIndex(new SessionIndex.Index(store, null));
        GnapClient.Grant grant = new GnapClient.Grant();
        grant.subject = new Subject.Person("ada", Map.of(), false, null, null, null, null, null, null);
        try {
            field.set(null, tracking);
            int before = Demo.SESSIONS.size();
            GnapError refused = assertThrows(GnapError.class,
                    () -> Demo.admit(null, grant, "flow-untracked", Path.of("unused"), null));
            assertEquals("ssf", refused.code);
            assertEquals(before, Demo.SESSIONS.size(), "the untracked session is ended");
            assertFalse(Demo.FLOWS.containsKey("flow-untracked"), "its flow is freed for a retry");

            refuse[0] = false;
            String id = Demo.admit(null, grant, "flow-untracked", Path.of("unused"), null);
            assertNotNull(id);
            assertTrue(Demo.SESSIONS.containsKey(id));
            assertEquals(List.of(id), tracking.sessionIndex().byPerson("ada"));
            Demo.endSession(id, Demo.SESSIONS.get(id), false);
        } finally {
            field.set(null, saved);
        }
    }
}
