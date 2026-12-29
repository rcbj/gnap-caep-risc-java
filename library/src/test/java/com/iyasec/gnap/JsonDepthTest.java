// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.iyasec.gnap.ssf.Jws;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JSON nested past what any document this library reads needs is refused with an error. */
class JsonDepthTest {
    private static final String DEEP_ARRAY = "{\"a\":" + "[".repeat(50_000);
    private static final String DEEP_OBJECT = "{\"a\":".repeat(50_000);

    @Test
    void deepNestingIsAnErrorNotAnOverflow() {
        for (String text : List.of(DEEP_ARRAY, DEEP_OBJECT, "[".repeat(50_000) + "]".repeat(50_000))) {
            assertThrows(IllegalArgumentException.class, () -> Json.parse(text));
        }
    }

    @Test
    void ordinaryNestingStillParses() {
        String nested = "[".repeat(64) + "1" + "]".repeat(64);
        assertTrue(Json.parse(nested) instanceof List<?>);
        assertTrue(Json.parse("{\"a\":{\"b\":[1]}}") instanceof Map<?, ?>);
    }

    @Test
    void aDeeplyNestedSetHeaderOrPayloadIsRefused() {
        String ok = Json.b64url("{\"alg\":\"ES256\"}".getBytes(StandardCharsets.UTF_8));
        String deep = Json.b64url(DEEP_ARRAY.getBytes(StandardCharsets.UTF_8));
        String sig = Json.b64url(new byte[64]);
        for (String token : List.of(deep + "." + ok + "." + sig, ok + "." + deep + "." + sig)) {
            GnapError err = assertThrows(GnapError.class, () -> Jws.verify(token, List.of()));
            assertEquals("signature", err.code);
        }
    }
}
