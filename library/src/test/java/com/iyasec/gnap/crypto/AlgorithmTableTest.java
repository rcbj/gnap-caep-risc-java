// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap.crypto;

import com.iyasec.gnap.JwsAlgorithms;
import com.iyasec.gnap.SignerKey;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The algorithm table is the migration checklist: every IYA row names the release expected to
 * move it to Nimbus, and every algorithm the library or its documentation names has a row.
 */
class AlgorithmTableTest {
    @Test
    void everyIyaRowNamesTheReleaseExpectedToAddIt() {
        List<String> missing = new ArrayList<>();
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) {
            if (row.provider() == Provider.IYA) {
                if (row.expectedIn() == null || row.expectedIn().isBlank()) missing.add(row.alg());
            } else {
                assertNull(row.expectedIn(), row.alg() + " is STANDARD and needs no expected release");
            }
        }
        assertEquals(List.of(), missing, "IYA rows without expectedIn");
    }

    @Test
    void everyAlgorithmTheLibraryNamesHasARowAndNoOther() {
        Set<String> named = new LinkedHashSet<>(JwsAlgorithms.ASYMMETRIC);
        named.addAll(SignerKey.ALGORITHMS);
        Set<String> rows = new LinkedHashSet<>();
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) assertTrue(rows.add(row.alg()), "duplicate row " + row.alg());
        assertEquals(named, rows);
        for (String alg : named) assertNotNull(AlgorithmTable.implementation(alg), alg);
    }

    @Test
    void everyAlgorithmInTheDocumentationHasARowWithTheDocumentedProvider() throws Exception {
        Path page = Path.of("../docs/algorithms.md");
        if (!Files.exists(page)) page = Path.of("docs/algorithms.md");
        String text = Files.readString(page);
        // The Verified table: | `alg` | kind | verified on | provider | notes |
        Pattern row = Pattern.compile("^\\| `([A-Za-z0-9-]+)` \\|[^|]*\\|[^|]*\\| (Nimbus|iya) \\|", Pattern.MULTILINE);
        Matcher m = row.matcher(text);
        Set<String> documented = new LinkedHashSet<>();
        while (m.find()) {
            String alg = m.group(1);
            documented.add(alg);
            AlgorithmTable.Row tableRow = AlgorithmTable.row(alg);
            assertNotNull(tableRow, alg + " is in docs/algorithms.md and has no row");
            assertEquals("Nimbus".equals(m.group(2)) ? Provider.STANDARD : Provider.IYA, tableRow.provider(),
                    alg + ": docs/algorithms.md names another provider");
        }
        assertFalse(documented.isEmpty(), "no algorithm row found in docs/algorithms.md");
        for (AlgorithmTable.Row tableRow : AlgorithmTable.ROWS) {
            assertTrue(documented.contains(tableRow.alg()), tableRow.alg() + " has a row and is not in docs/algorithms.md");
        }
    }

    @Test
    void theStandardRowsAreNimbusAndTheIyaRowsAreThisLibrarys() {
        for (AlgorithmTable.Row row : AlgorithmTable.ROWS) {
            JoseProvider provider = AlgorithmTable.implementation(row.alg());
            assertEquals(row.provider(), provider.provider(), row.alg());
            assertEquals(row.provider() == Provider.STANDARD ? NimbusJoseProvider.class : IyaJoseProvider.class,
                    provider.getClass(), row.alg());
        }
        assertNull(AlgorithmTable.row("none"));
        assertNull(AlgorithmTable.row("HS256"));
        assertNull(AlgorithmTable.row("RS1"));
    }
}
