// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.demo;

import com.iyasec.gnap.GnapClient;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The receiver's cached grant is dropped on a 401 to its own token, and only then. */
class ReceiverGrantTest {
    @Test
    void aRefusalOfTheCachedTokenDropsItAndAnotherDoesNot() throws Exception {
        Field grantField = Demo.class.getDeclaredField("receiverGrant");
        Field droppedField = Demo.class.getDeclaredField("receiverGrantDropped");
        grantField.setAccessible(true);
        droppedField.setAccessible(true);
        Object savedGrant = grantField.get(null);
        Object savedDropped = droppedField.get(null);
        try {
            GnapClient.Grant held = new GnapClient.Grant();
            held.accessToken = "current";
            grantField.set(null, held);
            droppedField.set(null, false);
            // A 401 to a grant already replaced leaves the current one alone.
            assertFalse(Demo.dropReceiverGrant("GNAP earlier"));
            assertFalse(Demo.dropReceiverGrant(null));
            assertSame(held, grantField.get(null));
            assertFalse((Boolean) droppedField.get(null));
            assertTrue(Demo.dropReceiverGrant("GNAP current"));
            assertNull(grantField.get(null));
            assertTrue((Boolean) droppedField.get(null));
            // Already dropped: a second 401 from the same poll round changes nothing.
            assertFalse(Demo.dropReceiverGrant("GNAP current"));
        } finally {
            grantField.set(null, savedGrant);
            droppedField.set(null, savedDropped);
        }
    }
}
