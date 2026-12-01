// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.gnap.demo;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The signed-in home's three tabs. Callers pass the PEP map; nothing here reads the live client. */
class HomeTabsTest {
    @Test
    void signedInHomeHasIdentityEventsAndPolicyTabs() {
        String pages = "<p><a href=\"/attribute-protected\">Attribute-protected</a> <a href=\"/orders/42\">Order 42</a></p>";
        String home = Demo.signedInDocument("ada", pages, "identity", null, null, List.of(), "not configured");
        assertTabs(home, "identity");
        assertTrue(home.contains("<h1>Signed in as ada</h1>"), home);
        assertTrue(home.contains("href=\"/attribute-protected\"") && home.contains("href=\"/orders/42\""), home);
        assertTrue(home.contains("action=\"/logout\""), home);
        assertTrue(home.contains("data-tab=\"identity\""), home);
        assertTrue(home.contains("id=\"signal-count\"></span>"), home);

        List<Map<String, String>> recorded = List.of(
                Map.of("type", "https://schemas.openid.net/secevent/caep/event-type/session-revoked", "jti", "j-1"),
                Map.of("type", "https://schemas.openid.net/secevent/ssf/event-type/verification", "jti", "j-2"));
        String events = Demo.signedInDocument("ada", pages, "events", "sent", null, recorded, "listening");
        assertTabs(events, "events");
        assertTrue(events.contains("data-tab=\"events\""), events);
        assertTrue(events.contains("action=\"/signals/verify\""), events);
        assertTrue(events.contains(">Request verification event</button>"), events);
        assertTrue(events.contains("class=\"log-item\""), events);
        assertTrue(events.indexOf("j-2") < events.indexOf("j-1"), events);
        assertTrue(events.contains("A verification event was requested; it appears below when the transmitter sends it."), events);
        assertFalse(events.contains("verification event requested"), events);
        assertTrue(events.contains("id=\"signal-count\">2</span>"), events);

        String none = Demo.signedInDocument("ada", pages, "pep", null, null, List.of(), "");
        assertTabs(none, "pep");
        assertTrue(none.contains("data-tab=\"pep\""), none);
        assertTrue(none.contains("<h2>Policy enforcement</h2>"), none);
        assertTrue(none.contains("No policy enforcement point is configured."), none);

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("name", "demo");
        status.put("mode", "local");
        status.put("decisions", 4);
        status.put("allowed", 3);
        status.put("refused", 1);
        String panel = Demo.policyPanel(status);
        assertTrue(panel.startsWith("<h2>Policy enforcement</h2><details class=\"card pane\" id=\"pep-decisions\" open>"), panel);
        assertTrue(panel.contains("id=\"pep-decisions\""), panel);
        assertTrue(panel.contains("id=\"pep-cached-policy\""), panel);
        assertTrue(panel.contains("id=\"pep-the-pep\""), panel);
        assertTrue(panel.contains("id=\"pep-control-plane\""), panel);
        assertTrue(panel.contains("<th>Decisions</th><td>4</td>"), panel);
        assertTrue(panel.contains("<th>Allowed</th><td>3</td>"), panel);
        assertTrue(panel.contains("<th>Denied</th><td>1</td>"), panel);
        assertTrue(panel.contains("<th>Policy set version</th>"), panel);
        assertFalse(panel.contains("Permit cache"), panel);
        assertFalse(panel.contains("No policy enforcement point is configured."), panel);
    }

    private static void assertTabs(String page, String active) {
        assertTrue(page.contains("<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"), page);
        assertTrue(page.contains(">Identity</a>"), page);
        assertTrue(page.contains("CAEP &amp; RISC events"), page);
        assertTrue(page.contains(">Policy enforcement</a>"), page);
        assertTrue(page.contains("href=\"/?tab=identity\""), page);
        assertTrue(page.contains("href=\"/?tab=events\""), page);
        assertTrue(page.contains("href=\"/?tab=pep\""), page);
        assertTrue(page.contains("href=\"/?tab=" + active + "\" aria-selected=\"true\""), page);
    }
}
