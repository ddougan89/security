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

package org.opensearch.security.securityconf.impl.v7;

import java.io.IOException;
import java.net.URL;
import java.util.List;

import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class RoleV7Test {

    private URL testYamlUrl;

    @Before
    public void setUp() throws Exception {
        // Create a test YAML file in resources
        testYamlUrl = RoleV7Test.class.getResource("/test-role.yml");
    }

    @Test
    public void testFromYmlFileWithValidInput() throws Exception {
        // Given a valid YAML file with both cluster and index permissions
        // test-role.yml content:
        /*
        cluster_permissions:
          - "cluster:admin/opensearch/monitor"
          - "cluster:admin/opensearch/upgrade"
        index_permissions:
          - index_patterns:
              - "test-*"
              - "index-*"
            allowed_actions:
              - "read"
              - "write"
        */

        // When
        RoleV7 role = RoleV7.fromPluginPermissionsFile(testYamlUrl);

        // Then
        assertNotNull(role);
        assertEquals(2, role.getCluster_permissions().size());
        assertTrue(role.getCluster_permissions().contains("cluster:monitor/health"));
        assertTrue(role.getCluster_permissions().contains("cluster:monitor/shards"));

        assertEquals(1, role.getIndex_permissions().size());
        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);
        assertEquals(2, indexPerm.getIndex_patterns().size());
        assertTrue(indexPerm.getIndex_patterns().contains("test-*"));
        assertTrue(indexPerm.getIndex_patterns().contains("index-*"));
        assertEquals(2, indexPerm.getAllowed_actions().size());
        assertTrue(indexPerm.getAllowed_actions().contains("read"));
        assertTrue(indexPerm.getAllowed_actions().contains("write"));
    }

    @Test
    public void testFromYmlFileWithEmptyPermissions() throws Exception {
        // Given a YAML file with empty permissions
        // test-role-empty.yml content:
        /*
        cluster_permissions: []
        index_permissions: []
        */

        URL emptyYamlUrl = RoleV7Test.class.getResource("/test-role-empty.yml");

        // When
        RoleV7 role = RoleV7.fromPluginPermissionsFile(emptyYamlUrl);

        // Then
        assertNotNull(role);
        assertTrue(role.getCluster_permissions().isEmpty());
        assertTrue(role.getIndex_permissions().isEmpty());
    }

    @Test(expected = UnrecognizedPropertyException.class)
    public void testFromYmlFileWithInvalidYaml() throws Exception {
        // Given an invalid YAML file
        URL invalidYamlUrl = RoleV7Test.class.getResource("/test-role-invalid.yml");

        // When/Then
        RoleV7.fromPluginPermissionsFile(invalidYamlUrl); // Should throw an exception
    }

    @Test
    public void testFromYmlFileWithMissingIndexPermissions() throws Exception {
        // Given a YAML file with only cluster permissions
        // test-role-cluster-only.yml content:
        /*
        cluster_permissions:
          - "cluster:admin/opensearch/monitor"
        */

        URL clusterOnlyYamlUrl = RoleV7Test.class.getResource("/test-role-cluster-only.yml");

        // When
        RoleV7 role = RoleV7.fromPluginPermissionsFile(clusterOnlyYamlUrl);

        // Then
        assertNotNull(role);
        assertEquals(1, role.getCluster_permissions().size());
        assertTrue(role.getCluster_permissions().contains("cluster:monitor/health"));
        assertTrue(role.getIndex_permissions().isEmpty());
    }


    @Test
    public void testParseExcludePatterns() throws IOException {
        String yaml = """
            cluster_permissions:
              - "cluster_composite_ops"
            index_permissions:
              - index_patterns:
                  - "*"
                exclude_patterns:
                  - "*test*"
                  - ".opensearch*"
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);

        assertNotNull(role);
        assertEquals(1, role.getIndex_permissions().size());

        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);
        assertEquals(List.of("*"), indexPerm.getIndex_patterns());
        assertEquals(List.of("*test*", ".opensearch*"), indexPerm.getExclude_patterns());
        assertEquals(List.of("read"), indexPerm.getAllowed_actions());
    }

    @Test
    public void testParseExcludePatternsEmpty() throws IOException {
        String yaml = """
            index_permissions:
              - index_patterns:
                  - "logs-*"
                exclude_patterns: []
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);

        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);
        assertTrue(indexPerm.getExclude_patterns().isEmpty());
    }

    @Test
    public void testParseExcludePatternsNotSpecified() throws IOException {
        String yaml = """
            index_permissions:
              - index_patterns:
                  - "logs-*"
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);

        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);
        // Should default to empty list, not null
        assertNotNull(indexPerm.getExclude_patterns());
        assertTrue(indexPerm.getExclude_patterns().isEmpty());
    }

    @Test
    public void testParseMultipleIndexPermissionsWithExclude() throws IOException {
        String yaml = """
            index_permissions:
              - index_patterns:
                  - "public-*"
                allowed_actions:
                  - "read"
              - index_patterns:
                  - "shared-*"
                exclude_patterns:
                  - "shared-admin-*"
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);

        assertEquals(2, role.getIndex_permissions().size());

        // First permission - no exclude
        RoleV7.Index firstPerm = role.getIndex_permissions().get(0);
        assertEquals(List.of("public-*"), firstPerm.getIndex_patterns());
        assertTrue(firstPerm.getExclude_patterns().isEmpty());

        // Second permission - with exclude
        RoleV7.Index secondPerm = role.getIndex_permissions().get(1);
        assertEquals(List.of("shared-*"), secondPerm.getIndex_patterns());
        assertEquals(List.of("shared-admin-*"), secondPerm.getExclude_patterns());
    }

    @Test
    public void testParseExcludePatternsWithDlsFls() throws IOException {
        String yaml = """
            index_permissions:
              - index_patterns:
                  - "sensitive-*"
                exclude_patterns:
                  - "sensitive-public-*"
                dls: '{"term": {"department": "${user.department}"}}'
                fls:
                  - "~secret_field"
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);

        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);
        assertEquals(List.of("sensitive-*"), indexPerm.getIndex_patterns());
        assertEquals(List.of("sensitive-public-*"), indexPerm.getExclude_patterns());
        assertNotNull(indexPerm.getDls());
        assertEquals(1, indexPerm.getFls().size());
    }

    @Test
    public void testIndexToStringIncludesExcludePatterns() throws IOException {
        String yaml = """
            index_permissions:
              - index_patterns:
                  - "logs-*"
                exclude_patterns:
                  - "logs-backup-*"
                allowed_actions:
                  - "read"
            """;

        RoleV7 role = RoleV7.fromYamlString(yaml);
        RoleV7.Index indexPerm = role.getIndex_permissions().get(0);

        String str = indexPerm.toString();
        assertTrue(str.contains("index_patterns=[logs-*]"));
        assertTrue(str.contains("exclude_patterns=[logs-backup-*]"));
    }
}
