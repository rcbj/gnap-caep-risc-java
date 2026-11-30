// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.gnap;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An application without com.iyasec:iya-pep, compiled against the library
 * as it would be. {@link NoPepClasspathTest} loads it in {@link WithoutPep}
 * and calls {@link #run}. It must name no class of the package.
 */
public final class NoPepDriver {
    private NoPepDriver() {}

    public static List<String> run() {
        List<String> out = new ArrayList<>();
        out.add("available " + PepSupport.available());
        GnapClient plain = GnapClient.create(GnapClient.resolve(NoPepClasspathTest.config(null), Path.of(".")));
        out.add("pep " + (plain.pep() == null ? "null" : "present"));
        out.add("application " + plain.config().application);
        Map<String, Object> section = new LinkedHashMap<>();
        section.put("name", "pep-demo");
        section.put("assertionKey", "/nonexistent.pem");
        try {
            GnapClient.create(GnapClient.resolve(NoPepClasspathTest.config(section), Path.of(".")));
            out.add("created");
        } catch (GnapError err) {
            out.add("refused " + err.code + ": " + err.getMessage());
        }
        return out;
    }
}
