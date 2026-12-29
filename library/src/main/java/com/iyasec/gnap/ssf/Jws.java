// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.ssf;

import com.iyasec.gnap.Caught;
import com.iyasec.gnap.GnapError;
import com.iyasec.gnap.Json;
import com.iyasec.gnap.JwsAlgorithms;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.util.Base64URL;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verify a Security Event Token or an ID token. The key is chosen by kid and must fit the
 * algorithm (JwsAlgorithms.keyFits). none and HMAC are refused. The JWS is parsed and
 * verified by Nimbus JOSE+JWT ({@link JWSObject}) with the verifier the algorithm table
 * names (Nimbus's own, or this library's post-quantum one through the same interface).
 */
public final class Jws {
    /** Every algorithm a Security Event Token or an ID token may be signed with (JwsAlgorithms.ASYMMETRIC). */
    public static final List<String> ALGS = JwsAlgorithms.ASYMMETRIC;

    private Jws() {}

    public static Map<String, Object> verify(String token, List<Map<String, Object>> keys) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new GnapError("signature", "the token is not a compact JWS");
        }
        Map<String, Object> header;
        Map<String, Object> payload;
        try {
            header = Json.map(Json.parse(new String(b64(parts[0], "header"), StandardCharsets.UTF_8)));
            payload = Json.map(Json.parse(new String(b64(parts[1], "payload"), StandardCharsets.UTF_8)));
        } catch (GnapError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new GnapError("signature", "the token's header or payload is not JSON", err);
        }
        if (header == null || payload == null) throw new GnapError("signature", "the token's header or payload is not a JSON object");
        String alg = header.get("alg") == null ? "" : String.valueOf(header.get("alg"));
        String kty = JwsAlgorithms.keyType(alg);
        if (kty == null) {
            throw new GnapError("signature", "the token is signed with " + (alg.isEmpty() ? "(no alg)" : alg) + ", which this client does not verify (" + String.join(", ", ALGS) + ")");
        }
        if (header.containsKey("crit")) throw new GnapError("signature", "the token's header has a crit member this client does not understand");
        // RFC 7797's unencoded payload is not used for Security Event Tokens or ID tokens.
        if (header.containsKey("b64")) throw new GnapError("signature", "the token's header has a b64 member, which this client does not accept");
        String kid = header.get("kid") instanceof String text ? text : null;
        List<Map<String, Object>> candidates = new java.util.ArrayList<>();
        for (Map<String, Object> key : keys) {
            if (kid != null && !kid.equals(key.get("kid"))) continue;
            if (!JwsAlgorithms.keyFits(key, alg)) continue;
            if (key.get("use") != null && !"sig".equals(key.get("use"))) continue;
            if (key.get("alg") != null && !alg.equals(key.get("alg"))) continue;
            candidates.add(key);
        }
        if (candidates.isEmpty()) {
            String suffix = kid == null ? "" : " with kid " + kid;
            throw new GnapError("signature", "no " + kty + " signing key" + suffix + " was published");
        }
        // Nimbus parses the JWS (its header as a JWS header, the signing input from the parts as
        // sent); the policy above already refused every algorithm, header and key it must not see.
        b64(parts[2], "signature");
        JWSObject jws;
        try {
            jws = new JWSObject(new Base64URL(parts[0]), new Base64URL(parts[1]), new Base64URL(parts[2]));
        } catch (java.text.ParseException err) {
            Caught.error(err);
            throw new GnapError("signature", "the token's header is not a JWS header: " + err.getMessage(), err);
        }
        for (Map<String, Object> jwk : candidates) {
            JWSVerifier verifier = JwsAlgorithms.verifier(jwk, alg);
            if (verifier != null && verified(jws, verifier)) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("header", header);
                out.put("payload", payload);
                return out;
            }
        }
        throw new GnapError("signature", "the token's signature does not verify against the published keys");
    }

    private static boolean verified(JWSObject jws, JWSVerifier verifier) {
        try {
            return jws.verify(verifier);
        } catch (com.nimbusds.jose.JOSEException | IllegalStateException err) {
            Caught.warn(err);
            return false;
        }
    }

    private static byte[] b64(String value, String what) {
        if (value == null || !value.matches("[A-Za-z0-9_-]*")) throw new GnapError("signature", "the JWS " + what + " is not base64url");
        try {
            return Json.b64urlDecode(value);
        } catch (IllegalArgumentException err) {
            Caught.error(err);
            throw new GnapError("signature", "the JWS " + what + " is not base64url", err);
        }
    }
}
