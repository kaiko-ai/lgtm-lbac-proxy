package main

import (
	"fmt"
	"strings"

	"github.com/VictoriaMetrics/metricsql"
	"github.com/rs/zerolog/log"

	"github.com/prometheus/prometheus/model/labels"
)

// PromQLEnforcer enforces label policies on metrics queries.
//
// Queries are parsed as MetricsQL, the VictoriaMetrics query language. It is a
// superset of PromQL, so PromQL queries keep working, and VictoriaMetrics
// functions such as increase_pure are accepted too.
type PromQLEnforcer struct{}

// Enforce adds the policy's label filters to every series selector in the query.
//
// A selector that already has a positive filter (= or =~) on a policy label is
// checked against the policy and left as it is. Every other selector gets the
// policy filter, including one that only has a negative filter (!= or !~) on
// that label: a negative filter alone would match everything else.
func (PromQLEnforcer) Enforce(query string, policy LabelPolicy) (string, error) {
	log.Trace().Str("function", "enforce").Str("query", query).Interface("policy", policy).Msg("input")

	if err := policy.Validate(); err != nil {
		return "", fmt.Errorf("invalid policy: %w", err)
	}

	if query == "" {
		query = buildQueryFromPolicy(policy)
		log.Trace().Str("function", "enforce").Str("query", query).Msg("built from empty")
	}

	expr, err := metricsql.Parse(query)
	if err != nil {
		return "", fmt.Errorf("failed to parse query: %w", err)
	}

	allowed := allowedValuesByLabel(policy)
	policyFilters := make([]metricsql.LabelFilter, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		policyFilters = append(policyFilters, matcherToFilter(ruleToMatcher(rule)))
	}

	var enforceErr error
	metricsql.VisitAll(expr, func(e metricsql.Expr) {
		me, ok := e.(*metricsql.MetricExpr)
		if !ok || enforceErr != nil {
			return
		}
		// A selector can hold several groups joined by `or`: {a="1" or b="2"}.
		// Each group is a selector of its own, so each is enforced.
		for i, group := range me.LabelFilterss {
			group, err := enforceFilterGroup(group, allowed, policyFilters)
			if err != nil {
				enforceErr = err
				return
			}
			me.LabelFilterss[i] = group
		}
	})
	if enforceErr != nil {
		return "", enforceErr
	}

	result := string(expr.AppendString(nil))
	log.Trace().Str("function", "enforce").Str("query", result).Msg("output")
	return result, nil
}

// enforceFilterGroup checks the positive filters on policy labels and adds the
// policy filter for every policy label without one.
func enforceFilterGroup(group []metricsql.LabelFilter, allowed map[string]*allowedValues, policyFilters []metricsql.LabelFilter) ([]metricsql.LabelFilter, error) {
	scoped := make(map[string]bool)
	present := make(map[metricsql.LabelFilter]bool)
	for _, lf := range group {
		present[lf] = true
		allowedValues, hasRule := allowed[lf.Label]
		if !hasRule || lf.IsNegative {
			continue
		}
		if err := validateMatcherWithValues(filterToMatcher(lf), allowedValues); err != nil {
			return nil, err
		}
		scoped[lf.Label] = true
	}
	for _, pf := range policyFilters {
		if !scoped[pf.Label] && !present[pf] {
			group = append(group, pf)
		}
	}
	return group, nil
}

func matcherToFilter(m *labels.Matcher) metricsql.LabelFilter {
	return metricsql.LabelFilter{
		Label:      m.Name,
		Value:      m.Value,
		IsRegexp:   m.Type == labels.MatchRegexp || m.Type == labels.MatchNotRegexp,
		IsNegative: m.Type == labels.MatchNotEqual || m.Type == labels.MatchNotRegexp,
	}
}

func filterToMatcher(lf metricsql.LabelFilter) *labels.Matcher {
	t := labels.MatchEqual
	switch {
	case lf.IsRegexp && lf.IsNegative:
		t = labels.MatchNotRegexp
	case lf.IsRegexp:
		t = labels.MatchRegexp
	case lf.IsNegative:
		t = labels.MatchNotEqual
	}
	return &labels.Matcher{Name: lf.Label, Type: t, Value: lf.Value}
}

// buildQueryFromPolicy constructs a minimal query from LabelPolicy rules.
// Example: {namespace=~"prod|staging", team!="frontend"}
func buildQueryFromPolicy(policy LabelPolicy) string {
	var matchers []string
	for _, rule := range policy.Rules {
		matchers = append(matchers, buildMatcherString(rule))
	}
	return fmt.Sprintf("{%s}", strings.Join(matchers, ", "))
}

// buildMatcherString creates a matcher string from a LabelRule.
// Handles multiple values by combining them with regex OR (|).
func buildMatcherString(rule LabelRule) string {
	m := ruleToMatcher(rule)
	return fmt.Sprintf("%s%s%q", m.Name, m.Type, m.Value)
}

// validateMatcherWithValues checks if a positive matcher complies with the allowed values.
func validateMatcherWithValues(matcher *labels.Matcher, allowedValues *allowedValues) error {
	switch matcher.Type {
	case labels.MatchEqual:
		if !allowedValues.allows(matcher.Value) {
			return fmt.Errorf("unauthorized %s: %s", matcher.Name, matcher.Value)
		}
	case labels.MatchRegexp:
		// Every pipe-separated alternative must be allowed.
		for _, v := range strings.Split(matcher.Value, "|") {
			if !allowedValues.allows(v) {
				return fmt.Errorf("unauthorized %s: %s", matcher.Name, v)
			}
		}
	}
	return nil
}
