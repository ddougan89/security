/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */
package org.opensearch.security.privileges;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.security.support.WildcardMatcher;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

public class IndexPatternTest {

    // Empty index metadata for tests that don't need alias/data stream resolution
    private static final Map<String, IndexAbstraction> EMPTY_INDEX_METADATA = Collections.emptyMap();


    @Test
    public void testFromWithIncludePatternsOnly() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*", "metrics-*"));

        assertTrue(pattern.hasStaticPattern());
        assertFalse(pattern.hasExcludePatterns());
        assertFalse(pattern.isEmpty());
    }

    @Test
    public void testFromWithIncludeAndExcludePatterns() {
        IndexPattern pattern = IndexPattern.from(
            List.of("logs-*"),
            List.of("logs-backup-*")
        );

        assertTrue(pattern.hasStaticPattern());
        assertTrue(pattern.hasExcludePatterns());
        assertTrue(pattern.hasStaticExcludePattern());
        assertFalse(pattern.hasDynamicExcludePattern());
    }

    @Test
    public void testFromWithNullExcludePatterns() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), null);

        assertTrue(pattern.hasStaticPattern());
        assertFalse(pattern.hasExcludePatterns());
    }

    @Test
    public void testFromWithEmptyExcludePatterns() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), List.of());

        assertTrue(pattern.hasStaticPattern());
        assertFalse(pattern.hasExcludePatterns());
    }


    @Test
    public void testBuilderWithExcludePatterns() {
        IndexPattern.Builder builder = new IndexPattern.Builder();
        builder.add(List.of("*"));
        builder.addExcludePatterns(List.of("*test*", ".opensearch*"));

        IndexPattern pattern = builder.build();

        assertTrue(pattern.hasStaticPattern());
        assertTrue(pattern.hasStaticExcludePattern());
    }

    @Test
    public void testBuilderChaining() {
        IndexPattern pattern = new IndexPattern.Builder()
            .add(List.of("logs-*"))
            .addExcludePatterns(List.of("logs-backup-*"))
            .build();

        assertTrue(pattern.hasStaticPattern());
        assertTrue(pattern.hasStaticExcludePattern());
    }

    @Test
    public void testBuilderWithMultipleAddCalls() {
        IndexPattern.Builder builder = new IndexPattern.Builder();
        builder.add(List.of("logs-*"));
        builder.add(List.of("metrics-*"));
        builder.addExcludePatterns(List.of("*-backup-*"));
        builder.addExcludePatterns(List.of("*-archive-*"));

        IndexPattern pattern = builder.build();

        assertTrue(pattern.hasStaticPattern());
        assertTrue(pattern.hasStaticExcludePattern());
    }


    @Test
    public void testGetStaticPattern() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));

        WildcardMatcher includeMatcher = pattern.getStaticPattern();
        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        assertTrue(includeMatcher.test("logs-2024"));
        assertTrue(includeMatcher.test("logs-backup-2024"));  // Include matcher matches
        assertTrue(excludeMatcher.test("logs-backup-2024"));  // Exclude matcher also matches
        assertFalse(excludeMatcher.test("logs-2024"));        // Exclude matcher doesn't match
    }

    @Test
    public void testStaticPatternWithWildcardInclude() {
        IndexPattern pattern = IndexPattern.from(
            List.of("*"),
            List.of("*test*", ".opensearch*")
        );

        WildcardMatcher includeMatcher = pattern.getStaticPattern();
        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        // Include matcher matches everything
        assertTrue(includeMatcher.test("production-logs"));
        assertTrue(includeMatcher.test("test-index"));
        assertTrue(includeMatcher.test(".opensearch-security"));

        // Exclude matcher matches specific patterns
        assertTrue(excludeMatcher.test("test-index"));
        assertTrue(excludeMatcher.test("my-test-data"));
        assertTrue(excludeMatcher.test(".opensearch-security"));
        assertFalse(excludeMatcher.test("production-logs"));
    }

    @Test
    public void testStaticPatternWithRegexExclude() {
        IndexPattern pattern = IndexPattern.from(
            List.of("*"),
            List.of("/^.*backup.*/")
        );

        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        assertTrue(excludeMatcher.test("my-backup-index"));
        assertTrue(excludeMatcher.test("backup-logs"));
        assertTrue(excludeMatcher.test("logs-backup-2024"));
        assertFalse(excludeMatcher.test("production-logs"));
    }


    @Test
    public void testHasStaticPattern() {
        IndexPattern withStatic = IndexPattern.from(List.of("logs-*"), null);
        IndexPattern withoutStatic = IndexPattern.from(List.of("index_${user.name}"), null);

        assertTrue(withStatic.hasStaticPattern());
        assertFalse(withoutStatic.hasStaticPattern());
    }

    @Test
    public void testHasStaticExcludePattern() {
        IndexPattern withExclude = IndexPattern.from(List.of("*"), List.of("test-*"));
        IndexPattern withoutExclude = IndexPattern.from(List.of("*"), null);
        IndexPattern withDynamicExclude = IndexPattern.from(List.of("*"), List.of("private_${user.name}"));

        assertTrue(withExclude.hasStaticExcludePattern());
        assertFalse(withoutExclude.hasStaticExcludePattern());
        assertFalse(withDynamicExclude.hasStaticExcludePattern());
    }

    @Test
    public void testHasDynamicExcludePattern() {
        IndexPattern withDynamic = IndexPattern.from(List.of("*"), List.of("private_${user.name}"));
        IndexPattern withoutDynamic = IndexPattern.from(List.of("*"), List.of("test-*"));

        assertTrue(withDynamic.hasDynamicExcludePattern());
        assertFalse(withoutDynamic.hasDynamicExcludePattern());
    }

    @Test
    public void testHasExcludePatterns() {
        IndexPattern withStatic = IndexPattern.from(List.of("*"), List.of("test-*"));
        IndexPattern withDynamic = IndexPattern.from(List.of("*"), List.of("private_${user.name}"));
        IndexPattern withBoth = IndexPattern.from(List.of("*"), List.of("test-*", "private_${user.name}"));
        IndexPattern withNone = IndexPattern.from(List.of("*"), null);

        assertTrue(withStatic.hasExcludePatterns());
        assertTrue(withDynamic.hasExcludePatterns());
        assertTrue(withBoth.hasExcludePatterns());
        assertFalse(withNone.hasExcludePatterns());
    }

    @Test
    public void testIsEmpty() {
        IndexPattern notEmpty = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));
        IndexPattern empty = IndexPattern.EMPTY;

        assertFalse(notEmpty.isEmpty());
        assertTrue(empty.isEmpty());
    }


    @Test
    public void testDynamicOnly() {
        IndexPattern pattern = IndexPattern.from(
            List.of("logs-*", "index_${user.name}"),
            List.of("*-backup-*", "private_${user.name}")
        );

        IndexPattern dynamicOnly = pattern.dynamicOnly();

        assertFalse(dynamicOnly.hasStaticPattern());
        assertFalse(dynamicOnly.hasStaticExcludePattern());
        assertTrue(dynamicOnly.hasDynamicPattern());
        assertTrue(dynamicOnly.hasDynamicExcludePattern());
    }

    @Test
    public void testDynamicOnlyWithNoTemplates() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), List.of("*-backup-*"));

        IndexPattern dynamicOnly = pattern.dynamicOnly();

        assertEquals(IndexPattern.EMPTY, dynamicOnly);
    }


    @Test
    public void testEqualsWithSamePatterns() {
        IndexPattern pattern1 = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));
        IndexPattern pattern2 = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));

        assertEquals(pattern1, pattern2);
        assertEquals(pattern1.hashCode(), pattern2.hashCode());
    }

    @Test
    public void testEqualsWithDifferentIncludePatterns() {
        IndexPattern pattern1 = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));
        IndexPattern pattern2 = IndexPattern.from(List.of("metrics-*"), List.of("logs-backup-*"));

        assertNotEquals(pattern1, pattern2);
    }

    @Test
    public void testEqualsWithDifferentExcludePatterns() {
        IndexPattern pattern1 = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));
        IndexPattern pattern2 = IndexPattern.from(List.of("logs-*"), List.of("logs-archive-*"));

        assertNotEquals(pattern1, pattern2);
    }

    @Test
    public void testEqualsWithAndWithoutExcludePatterns() {
        IndexPattern withExclude = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));
        IndexPattern withoutExclude = IndexPattern.from(List.of("logs-*"), null);

        assertNotEquals(withExclude, withoutExclude);
    }


    @Test
    public void testToStringWithoutExclude() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), null);

        String str = pattern.toString();
        assertTrue(str.contains("logs-*"));
        assertFalse(str.contains("EXCLUDE"));
    }

    @Test
    public void testToStringWithExclude() {
        IndexPattern pattern = IndexPattern.from(List.of("logs-*"), List.of("logs-backup-*"));

        String str = pattern.toString();
        assertTrue(str.contains("logs-*"));
        assertTrue(str.contains("EXCLUDE["));
        assertTrue(str.contains("logs-backup-*"));
    }

    @Test
    public void testToStringEmpty() {
        String str = IndexPattern.EMPTY.toString();
        assertEquals("<NONE>", str);
    }


    @Test
    public void testExcludeAllPattern() {
        // Include all, exclude all - should match nothing
        IndexPattern pattern = IndexPattern.from(List.of("*"), List.of("*"));

        WildcardMatcher includeMatcher = pattern.getStaticPattern();
        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        // Both matchers match everything
        assertTrue(includeMatcher.test("any-index"));
        assertTrue(excludeMatcher.test("any-index"));
    }

    @Test
    public void testExcludeMoreSpecificThanInclude() {
        // Include logs-*, exclude logs-backup-*
        IndexPattern pattern = IndexPattern.from(
            List.of("logs-*"),
            List.of("logs-backup-*")
        );

        WildcardMatcher includeMatcher = pattern.getStaticPattern();
        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        // logs-2024 should be included, not excluded
        assertTrue(includeMatcher.test("logs-2024"));
        assertFalse(excludeMatcher.test("logs-2024"));

        // logs-backup-2024 should be both included and excluded
        assertTrue(includeMatcher.test("logs-backup-2024"));
        assertTrue(excludeMatcher.test("logs-backup-2024"));

        // metrics-2024 should not be included
        assertFalse(includeMatcher.test("metrics-2024"));
    }

    @Test
    public void testMultipleExcludePatterns() {
        IndexPattern pattern = IndexPattern.from(
            List.of("*"),
            List.of("*test*", "*backup*", ".opensearch*", ".kibana*")
        );

        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();

        assertTrue(excludeMatcher.test("test-index"));
        assertTrue(excludeMatcher.test("my-test-data"));
        assertTrue(excludeMatcher.test("backup-logs"));
        assertTrue(excludeMatcher.test("logs-backup-2024"));
        assertTrue(excludeMatcher.test(".opensearch-security"));
        assertTrue(excludeMatcher.test(".kibana_1"));
        assertFalse(excludeMatcher.test("production-logs"));
        assertFalse(excludeMatcher.test("metrics-2024"));
    }

    @Test
    public void testDateMathExcludePattern() {
        // Date math patterns are detected by <...> syntax
        IndexPattern pattern = IndexPattern.from(
            List.of("logs-*"),
            List.of("<logs-{now/d}>")
        );

        // Date math patterns are dynamic, not static
        assertFalse(pattern.hasStaticExcludePattern());
        assertTrue(pattern.hasDynamicExcludePattern());
    }

    @Test
    public void testUserAttributeExcludePattern() {
        // User attribute patterns contain ${...}
        IndexPattern pattern = IndexPattern.from(
            List.of("*"),
            List.of("private_${user.name}", "team_${attr.team}_*")
        );

        // User attribute patterns are dynamic, not static
        assertFalse(pattern.hasStaticExcludePattern());
        assertTrue(pattern.hasDynamicExcludePattern());
    }

    @Test
    public void testMixedStaticAndDynamicExcludePatterns() {
        IndexPattern pattern = IndexPattern.from(
            List.of("*"),
            List.of("*test*", "private_${user.name}", "<logs-{now/d}>")
        );

        assertTrue(pattern.hasStaticExcludePattern());
        assertTrue(pattern.hasDynamicExcludePattern());
        assertTrue(pattern.hasExcludePatterns());

        // Static exclude matcher should only contain *test*
        WildcardMatcher excludeMatcher = pattern.getStaticExcludePattern();
        assertTrue(excludeMatcher.test("my-test-index"));
        assertFalse(excludeMatcher.test("production-logs"));
    }
}
