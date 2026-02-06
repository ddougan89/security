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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.google.common.collect.ImmutableList;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.security.support.WildcardMatcher;

/**
 * Aggregates index patterns defined in roles and segments them into patterns using template expressions ("index_${user.name}"),
 * patterns using date math and plain patterns. This segmentation is needed because only plain patterns can be used
 * to pre-compute privilege maps. The other types of patterns need to be evaluated "live" during the actual request.
 * <p>
 * This class also supports exclude patterns. An index matches if it matches ANY include pattern AND does NOT match
 * ANY exclude pattern.
 */
public class IndexPattern {
    private static final Logger log = LogManager.getLogger(IndexPattern.class);

    /**
     * An IndexPattern which does not match any index.
     */
    public static final IndexPattern EMPTY = new IndexPattern(
        WildcardMatcher.NONE,
        ImmutableList.of(),
        ImmutableList.of(),
        WildcardMatcher.NONE,
        ImmutableList.of(),
        ImmutableList.of()
    );

    /**
     * Plain index patterns without any dynamic expressions like user attributes and date math.
     * This can be not null. If this instance cannot match any static pattern, this will be WildcardMatcher.NONE.
     */
    private final WildcardMatcher staticPattern;

    /**
     * Index patterns which contain user attributes (like ${user.name})
     */
    private final ImmutableList<String> patternTemplates;

    /**
     * Index patterns which contain date math (like <index_{now}>)
     */
    private final ImmutableList<String> dateMathExpressions;

    /**
     * Plain exclude patterns without any dynamic expressions like user attributes and date math.
     * If this instance has no static exclude pattern, this will be WildcardMatcher.NONE.
     */
    private final WildcardMatcher staticExcludePattern;

    /**
     * Exclude patterns which contain user attributes (like ${user.name})
     */
    private final ImmutableList<String> excludePatternTemplates;

    /**
     * Exclude patterns which contain date math (like <index_{now}>)
     */
    private final ImmutableList<String> excludeDateMathExpressions;

    private final int hashCode;

    private IndexPattern(
        WildcardMatcher staticPattern,
        ImmutableList<String> patternTemplates,
        ImmutableList<String> dateMathExpressions,
        WildcardMatcher staticExcludePattern,
        ImmutableList<String> excludePatternTemplates,
        ImmutableList<String> excludeDateMathExpressions
    ) {
        this.staticPattern = staticPattern;
        this.patternTemplates = patternTemplates;
        this.dateMathExpressions = dateMathExpressions;
        this.staticExcludePattern = staticExcludePattern;
        this.excludePatternTemplates = excludePatternTemplates;
        this.excludeDateMathExpressions = excludeDateMathExpressions;
        this.hashCode = Objects.hash(
            staticPattern,
            patternTemplates,
            dateMathExpressions,
            staticExcludePattern,
            excludePatternTemplates,
            excludeDateMathExpressions
        );
    }

    public boolean matches(String index, PrivilegesEvaluationContext context, Map<String, IndexAbstraction> indexMetadata)
        throws PrivilegesEvaluationException {
        // First check if index is included
        boolean included = matchesIncludePatterns(index, context, indexMetadata);
        if (!included) {
            return false;
        }

        // Then check if index is excluded (only if it was included)
        boolean excluded = matchesExcludePatterns(index, context);
        return !excluded;
    }

    /**
     * Checks if the index matches any of the include patterns (static, templates, or date math).
     * Also checks alias and data stream inheritance.
     */
    private boolean matchesIncludePatterns(String index, PrivilegesEvaluationContext context, Map<String, IndexAbstraction> indexMetadata)
        throws PrivilegesEvaluationException {
        if (staticPattern != WildcardMatcher.NONE && staticPattern.test(index)) {
            return true;
        }

        if (!patternTemplates.isEmpty()) {
            for (String patternTemplate : this.patternTemplates) {
                try {
                    WildcardMatcher matcher = context.getRenderedMatcher(patternTemplate);

                    if (matcher.test(index)) {
                        return true;
                    }
                } catch (ExpressionEvaluationException e) {
                    throw new PrivilegesEvaluationException("Error while evaluating dynamic index pattern: " + patternTemplate, e);
                }
            }
        }

        if (!dateMathExpressions.isEmpty()) {
            IndexNameExpressionResolver indexNameExpressionResolver = context.getIndexNameExpressionResolver();

            // Note: The use of date math expressions in privileges is a bit odd, as it only provides a very limited
            // solution for the potential user case. A different approach might be nice.

            for (String dateMathExpression : this.dateMathExpressions) {
                try {
                    String resolvedExpression = indexNameExpressionResolver.resolveDateMathExpression(dateMathExpression);

                    WildcardMatcher matcher = WildcardMatcher.from(resolvedExpression);

                    if (matcher.test(index)) {
                        return true;
                    }
                } catch (Exception e) {
                    throw new PrivilegesEvaluationException("Error while evaluating date math expression: " + dateMathExpression, e);
                }
            }
        }

        IndexAbstraction indexAbstraction = indexMetadata.get(index);

        if (indexAbstraction instanceof IndexAbstraction.Index) {
            // Check for the privilege for aliases or data streams containing this index

            if (indexAbstraction.getParentDataStream() != null) {
                if (matches(indexAbstraction.getParentDataStream().getName(), context, indexMetadata)) {
                    return true;
                }
            }

            // Retrieve aliases: The use of getWriteIndex() is a bit messy, but it is the only way to access
            // alias metadata from here.
            for (String alias : indexAbstraction.getWriteIndex().getAliases().keySet()) {
                if (matches(alias, context, indexMetadata)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks if the index matches any of the exclude patterns (static, templates, or date math).
     * Returns true if the index should be excluded.
     */
    private boolean matchesExcludePatterns(String index, PrivilegesEvaluationContext context)
        throws PrivilegesEvaluationException {
        // Check static exclude patterns
        if (staticExcludePattern != WildcardMatcher.NONE && staticExcludePattern.test(index)) {
            return true;
        }

        // Check exclude pattern templates (with user attributes)
        if (!excludePatternTemplates.isEmpty()) {
            for (String patternTemplate : this.excludePatternTemplates) {
                try {
                    WildcardMatcher matcher = context.getRenderedMatcher(patternTemplate);

                    if (matcher.test(index)) {
                        return true;
                    }
                } catch (ExpressionEvaluationException e) {
                    throw new PrivilegesEvaluationException("Error while evaluating dynamic exclude pattern: " + patternTemplate, e);
                }
            }
        }

        // Check exclude date math expressions
        if (!excludeDateMathExpressions.isEmpty()) {
            IndexNameExpressionResolver indexNameExpressionResolver = context.getIndexNameExpressionResolver();

            for (String dateMathExpression : this.excludeDateMathExpressions) {
                try {
                    String resolvedExpression = indexNameExpressionResolver.resolveDateMathExpression(dateMathExpression);

                    WildcardMatcher matcher = WildcardMatcher.from(resolvedExpression);

                    if (matcher.test(index)) {
                        return true;
                    }
                } catch (Exception e) {
                    throw new PrivilegesEvaluationException("Error while evaluating exclude date math expression: " + dateMathExpression, e);
                }
            }
        }

        return false;
    }

    @Override
    public String toString() {
        StringBuilder result = new StringBuilder();

        // Include patterns
        if (staticPattern != WildcardMatcher.NONE) {
            result.append(staticPattern);
        }

        if (!patternTemplates.isEmpty()) {
            if (result.length() != 0) {
                result.append(" ");
            }
            result.append(String.join(",", patternTemplates));
        }

        if (!dateMathExpressions.isEmpty()) {
            if (result.length() != 0) {
                result.append(" ");
            }
            result.append(String.join(",", dateMathExpressions));
        }

        // Exclude patterns
        if (hasExcludePatterns()) {
            result.append(" EXCLUDE[");
            boolean first = true;

            if (staticExcludePattern != WildcardMatcher.NONE) {
                result.append(staticExcludePattern);
                first = false;
            }

            if (!excludePatternTemplates.isEmpty()) {
                if (!first) {
                    result.append(" ");
                }
                result.append(String.join(",", excludePatternTemplates));
                first = false;
            }

            if (!excludeDateMathExpressions.isEmpty()) {
                if (!first) {
                    result.append(" ");
                }
                result.append(String.join(",", excludeDateMathExpressions));
            }

            result.append("]");
        }

        return result.length() == 0 ? "<NONE>" : result.toString();
    }

    public WildcardMatcher getStaticPattern() {
        return staticPattern;
    }

    public WildcardMatcher getStaticExcludePattern() {
        return staticExcludePattern;
    }

    /**
     * Returns true if this object contains patterns which can be matched against indices upfront.
     */
    public boolean hasStaticPattern() {
        return staticPattern != WildcardMatcher.NONE;
    }

    /**
     * Returns true if this object contains static exclude patterns.
     */
    public boolean hasStaticExcludePattern() {
        return staticExcludePattern != WildcardMatcher.NONE;
    }

    /**
     * Returns true if this object contains patterns which must be matched against indices again for each request,
     * as they depend on user attributes or on the current time.
     */
    public boolean hasDynamicPattern() {
        return !patternTemplates.isEmpty() || !dateMathExpressions.isEmpty();
    }

    /**
     * Returns true if this object contains dynamic exclude patterns (templates or date math).
     */
    public boolean hasDynamicExcludePattern() {
        return !excludePatternTemplates.isEmpty() || !excludeDateMathExpressions.isEmpty();
    }

    /**
     * Returns true if this object has any exclude patterns (static or dynamic).
     */
    public boolean hasExcludePatterns() {
        return hasStaticExcludePattern() || hasDynamicExcludePattern();
    }

    /**
     * Returns a sub-set of this object, which includes only the patterns which must be matched against indices again for each request,
     * as they depend on user attributes or on the current time.
     */
    public IndexPattern dynamicOnly() {
        if (patternTemplates.isEmpty()
            && dateMathExpressions.isEmpty()
            && excludePatternTemplates.isEmpty()
            && excludeDateMathExpressions.isEmpty()) {
            return EMPTY;
        } else {
            return new IndexPattern(
                WildcardMatcher.NONE,
                this.patternTemplates,
                this.dateMathExpressions,
                WildcardMatcher.NONE,
                this.excludePatternTemplates,
                this.excludeDateMathExpressions
            );
        }
    }

    /**
     * Returns true if this object cannot match against any index name.
     */
    public boolean isEmpty() {
        return !hasStaticPattern() && !hasDynamicPattern();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof IndexPattern that)) return false;
        return Objects.equals(staticPattern, that.staticPattern)
            && Objects.equals(patternTemplates, that.patternTemplates)
            && Objects.equals(dateMathExpressions, that.dateMathExpressions)
            && Objects.equals(staticExcludePattern, that.staticExcludePattern)
            && Objects.equals(excludePatternTemplates, that.excludePatternTemplates)
            && Objects.equals(excludeDateMathExpressions, that.excludeDateMathExpressions);
    }

    @Override
    public int hashCode() {
        return hashCode;
    }

    public static class Builder {
        private List<WildcardMatcher> constantPatterns = new ArrayList<>();
        private List<String> patternTemplates = new ArrayList<>();
        private List<String> dateMathExpressions = new ArrayList<>();
        private List<WildcardMatcher> constantExcludePatterns = new ArrayList<>();
        private List<String> excludePatternTemplates = new ArrayList<>();
        private List<String> excludeDateMathExpressions = new ArrayList<>();

        public Builder add(List<String> source) {
            for (int i = 0; i < source.size(); i++) {
                try {
                    String indexPattern = source.get(i);

                    if (indexPattern.startsWith("<") && indexPattern.endsWith(">")) {
                        this.dateMathExpressions.add(indexPattern);
                    } else if (!UserAttributes.needsAttributeSubstitution(indexPattern)) {
                        this.constantPatterns.add(WildcardMatcher.from(indexPattern));
                    } else {
                        this.patternTemplates.add(indexPattern);
                    }
                } catch (Exception e) {
                    // This usually happens when the index pattern defines an unparseable regular expression
                    log.error("Error while creating index pattern for {}", source, e);
                }
            }
            return this;
        }

        public Builder addExcludePatterns(List<String> source) {
            if (source == null || source.isEmpty()) {
                return this;
            }

            for (int i = 0; i < source.size(); i++) {
                try {
                    String excludePattern = source.get(i);

                    if (excludePattern.startsWith("<") && excludePattern.endsWith(">")) {
                        this.excludeDateMathExpressions.add(excludePattern);
                    } else if (!UserAttributes.needsAttributeSubstitution(excludePattern)) {
                        this.constantExcludePatterns.add(WildcardMatcher.from(excludePattern));
                    } else {
                        this.excludePatternTemplates.add(excludePattern);
                    }
                } catch (Exception e) {
                    // This usually happens when the exclude pattern defines an unparseable regular expression
                    log.error("Error while creating exclude pattern for {}", source, e);
                }
            }
            return this;
        }

        public IndexPattern build() {
            return new IndexPattern(
                constantPatterns.size() != 0 ? WildcardMatcher.from(constantPatterns) : WildcardMatcher.NONE,
                ImmutableList.copyOf(patternTemplates),
                ImmutableList.copyOf(dateMathExpressions),
                constantExcludePatterns.size() != 0 ? WildcardMatcher.from(constantExcludePatterns) : WildcardMatcher.NONE,
                ImmutableList.copyOf(excludePatternTemplates),
                ImmutableList.copyOf(excludeDateMathExpressions)
            );
        }
    }

    /**
     * Creates an IndexPattern from include patterns only (no exclusions).
     * This maintains backward compatibility with existing code.
     */
    public static IndexPattern from(List<String> source) {
        return from(source, null);
    }

    /**
     * Creates an IndexPattern from include and exclude patterns.
     *
     * @param includePatterns patterns that an index must match to be included
     * @param excludePatterns patterns that, if matched, will exclude the index even if it matches include patterns
     */
    public static IndexPattern from(List<String> includePatterns, List<String> excludePatterns) {
        Builder builder = new Builder();
        builder.add(includePatterns);
        builder.addExcludePatterns(excludePatterns);
        return builder.build();
    }

    public static IndexPattern from(String... source) {
        return from(Arrays.asList(source));
    }
}
