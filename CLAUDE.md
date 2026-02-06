# Exclude Index Patterns Feature - Implementation Guide

## Goal

Add `exclude_patterns` support to role index permissions, allowing administrators to grant access to index patterns while explicitly excluding specific patterns.

**Target Syntax:**
```yaml
my_role:
  index_permissions:
    - index_patterns:
        - "*"
      exclude_patterns:
        - "*test*"
        - "*security*"
        - ".opensearch*"
      allowed_actions:
        - "read"
```

**Semantics:** An index matches if it matches ANY include pattern AND does NOT match ANY exclude pattern.

## Architecture Overview

### Core Classes

| File | Purpose |
|------|---------|
| `src/main/java/org/opensearch/security/securityconf/impl/v7/RoleV7.java` | YAML model - defines Index class with patterns |
| `src/main/java/org/opensearch/security/privileges/IndexPattern.java` | Pattern matching engine - segments static/dynamic/datemath patterns |
| `src/main/java/org/opensearch/security/support/WildcardMatcher.java` | Low-level pattern matching (wildcards, regex, exact) |
| `src/main/java/org/opensearch/security/privileges/actionlevel/RoleBasedActionPrivileges.java` | Privilege evaluation with pre-computed indices |
| `src/main/java/org/opensearch/security/dlic/rest/api/RolesApiAction.java` | REST API validation for role CRUD |

### Pattern Types

The system supports three pattern types (all must work for exclusions):

1. **Static patterns** - Plain wildcards: `logs-*`, `test-index`, `/^regex.*/`
2. **Pattern templates** - User attribute substitution: `index_${user.name}`
3. **Date math expressions** - Time-based: `<logs-{now/d}>`

### Current Workaround

Exclusions currently require regex negative lookahead:
```yaml
index_patterns:
  - "/^(?!.*test|.*security).*/"  # Matches all EXCEPT test/security
```

This is complex and error-prone. Native `exclude_patterns` provides a cleaner solution.

## Implementation Checklist

### 1. Model Layer - RoleV7.java

**File:** `src/main/java/org/opensearch/security/securityconf/impl/v7/RoleV7.java`

Add to the `Index` inner class (around line 105):

```java
public static class Index {
    private List<String> index_patterns = Collections.emptyList();
    private List<String> exclude_patterns = Collections.emptyList();  // ADD THIS
    private String dls;
    private List<String> fls = Collections.emptyList();
    private List<String> masked_fields = Collections.emptyList();
    private List<String> allowed_actions = Collections.emptyList();

    // ADD getter/setter for exclude_patterns
    public List<String> getExclude_patterns() {
        return exclude_patterns;
    }

    public void setExclude_patterns(List<String> exclude_patterns) {
        this.exclude_patterns = exclude_patterns;
    }

    // UPDATE toString() to include exclude_patterns
}
```

### 2. Pattern Matching - IndexPattern.java

**File:** `src/main/java/org/opensearch/security/privileges/IndexPattern.java`

Modify to support exclusion patterns:

```java
public class IndexPattern {
    // Existing fields for inclusion
    private final WildcardMatcher staticPattern;
    private final ImmutableList<String> patternTemplates;
    private final ImmutableList<String> dateMathExpressions;

    // ADD fields for exclusion
    private final WildcardMatcher staticExcludePattern;
    private final ImmutableList<String> excludePatternTemplates;
    private final ImmutableList<String> excludeDateMathExpressions;

    // MODIFY matches() method:
    public boolean matches(String index, PrivilegesEvaluationContext context,
                          Map<String, IndexAbstraction> indexMetadata) {
        // First check inclusion (existing logic)
        boolean included = matchesIncludePatterns(index, context, indexMetadata);
        if (!included) {
            return false;
        }

        // Then check exclusion
        boolean excluded = matchesExcludePatterns(index, context, indexMetadata);
        return !excluded;
    }

    // ADD Builder support for exclude patterns
    public static class Builder {
        // Add: addExcludePatterns(List<String> patterns)
    }
}
```

**Key method signature change:**
```java
public static IndexPattern from(List<String> includePatterns, List<String> excludePatterns)
```

### 3. Privilege Evaluation - RoleBasedActionPrivileges.java

**File:** `src/main/java/org/opensearch/security/privileges/actionlevel/RoleBasedActionPrivileges.java`

Update `IndexPrivileges` inner class to pass exclude patterns when building IndexPattern objects:

```java
// In the constructor or initialization, when iterating over role.getIndex_permissions():
for (RoleV7.Index indexPermission : role.getIndex_permissions()) {
    IndexPattern pattern = IndexPattern.from(
        indexPermission.getIndex_patterns(),
        indexPermission.getExclude_patterns()  // ADD THIS
    );
    // ... rest of logic
}
```

### 4. REST API Validation - RolesApiAction.java

**File:** `src/main/java/org/opensearch/security/dlic/rest/api/RolesApiAction.java`

The validation for `index_permissions` array items needs to accept `exclude_patterns`. This may require adding nested validation in `RoleRequestContentValidator` or updating the JSON schema.

Check if explicit validation is needed or if Jackson handles it automatically via RoleV7 deserialization.

### 5. DLS/FLS Consideration

**File:** `src/main/java/org/opensearch/security/privileges/dlsfls/AbstractRuleBasedPrivileges.java`

Ensure DLS/FLS rule matching also respects exclude patterns when determining which rules apply to which indices.

## Test Requirements

### Unit Tests

Create/update: `src/test/java/org/opensearch/security/privileges/IndexPatternTest.java`

```java
@Test
public void testExcludePatterns() {
    IndexPattern pattern = IndexPattern.from(
        List.of("logs-*"),
        List.of("logs-backup-*")
    );

    assertTrue(pattern.matches("logs-2024", context, metadata));
    assertFalse(pattern.matches("logs-backup-2024", context, metadata));
}

@Test
public void testExcludeWithUserAttributes() {
    IndexPattern pattern = IndexPattern.from(
        List.of("*"),
        List.of("private_${user.name}")
    );
    // Test with different user contexts
}

@Test
public void testExcludeWithWildcardInclude() {
    IndexPattern pattern = IndexPattern.from(
        List.of("*"),
        List.of("*test*", "*security*")
    );

    assertTrue(pattern.matches("production-logs", context, metadata));
    assertFalse(pattern.matches("test-index", context, metadata));
    assertFalse(pattern.matches("security-audit", context, metadata));
}
```

### Integration Tests

Update: `src/test/resources/roles_index_patterns.yml`

```yaml
exclude_patterns_role:
  description: "Role with exclude patterns"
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
```

### Test Cases

1. Basic exclusion with wildcard include
2. Multiple exclude patterns
3. Exclude patterns with user attribute templates
4. Exclude patterns with date math
5. Empty exclude_patterns (no-op)
6. Exclude all (no access)
7. Regex patterns in exclusions
8. Alias/data stream inheritance with exclusions
9. REST API: Create role with exclude_patterns
10. REST API: Patch role to add exclude_patterns
11. Backwards compatibility: existing roles without exclude_patterns

## Build and Test Commands

```bash
# Run all unit tests
./gradlew test

# Run specific test class
./gradlew test --tests "org.opensearch.security.privileges.IndexPatternTest"

# Run integration tests
./gradlew integrationTest

# Run specific integration test
./gradlew integrationTest --tests "*IndexPattern*"

# Full build with tests
./gradlew build
```

## Edge Cases

1. **Empty exclude_patterns**: Should behave identically to not specifying it
2. **All indices excluded**: Results in no access (include matches but all excluded)
3. **Exclude pattern more specific than include**: Works correctly (e.g., include `logs-*`, exclude `logs-backup-*`)
4. **Exclude pattern with no matching include**: No effect (already not included)
5. **Aliases**: If an alias is excluded, access through the alias is denied even if backing index would match
6. **Data streams**: Excluding a data stream should exclude access to its backing indices when accessed via the stream

## Example Configurations

### Allow all except system indices
```yaml
all_except_system:
  index_permissions:
    - index_patterns: ["*"]
      exclude_patterns: [".opensearch*", ".kibana*", ".security*"]
      allowed_actions: ["read", "write"]
```

### Allow logs except backup
```yaml
logs_no_backup:
  index_permissions:
    - index_patterns: ["logs-*", "metrics-*"]
      exclude_patterns: ["*-backup-*", "*-archive-*"]
      allowed_actions: ["read"]
```

### User-specific exclusions
```yaml
team_access:
  index_permissions:
    - index_patterns: ["team-*"]
      exclude_patterns: ["team-${user.name}-private"]
      allowed_actions: ["read"]
```

## References

- Existing negative lookahead test: `src/test/resources/roles_index_patterns.yml`
- Role YAML documentation: https://opensearch.org/docs/latest/security/configuration/yaml/
- WildcardMatcher patterns: Supports `*`, `?`, and `/regex/` syntax
