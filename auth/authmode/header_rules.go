// Copyright 2026 RelyChan Pte. Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authmode

import (
	"fmt"
	"strings"

	"github.com/hasura/goenvconf"
	"github.com/relychan/goutils"
)

// RelyAuthAllowListMatcherRule represents a matcher rule for a field.
type RelyAuthAllowListMatcherRule struct {
	// List of regular expressions that are allowed to access.
	Include []*goutils.RegexpMatcher
	// List of regular expressions that are denied to access.
	Exclude []*goutils.RegexpMatcher
}

// AllowListMatcherRuleFromConfig creates an allow list matcher rule from config.
func AllowListMatcherRuleFromConfig(
	conf RelyAuthAllowListConfig,
	getEnvFunc goenvconf.GetEnvFunc,
) (*RelyAuthAllowListMatcherRule, error) {
	include, err := regexpMatchersFromConfig(conf.Include, getEnvFunc)
	if err != nil {
		return nil, fmt.Errorf("include: %w", err)
	}

	// An empty include list allows every value. Fail instead if the list was configured.
	if conf.Include != nil && len(include) == 0 {
		return nil, fmt.Errorf("include: %w", ErrEmptyIncludeList)
	}

	exclude, err := regexpMatchersFromConfig(conf.Exclude, getEnvFunc)
	if err != nil {
		return nil, fmt.Errorf("exclude: %w", err)
	}

	result := &RelyAuthAllowListMatcherRule{
		Include: include,
		Exclude: exclude,
	}

	return result, nil
}

// IsValid checks if the request satisfies the security rule.
func (hr RelyAuthAllowListMatcherRule) IsValid(value string) bool {
	for _, rule := range hr.Exclude {
		if rule.MatchString(value) {
			return false
		}
	}

	if len(hr.Include) == 0 {
		return true
	}

	for _, rule := range hr.Include {
		if rule.MatchString(value) {
			return true
		}
	}

	return false
}

// RelyAuthHeaderRules represents a map of header rules.
type RelyAuthHeaderRules map[string]RelyAuthAllowListMatcherRule

// HeaderRulesFromConfig creates a header map with expression matchers from config.
func HeaderRulesFromConfig(
	conf map[string]RelyAuthAllowListConfig,
	getEnvFunc goenvconf.GetEnvFunc,
) (RelyAuthHeaderRules, error) {
	results := make(map[string]RelyAuthAllowListMatcherRule)

	for key, envVar := range conf {
		rule, err := AllowListMatcherRuleFromConfig(envVar, getEnvFunc)
		if err != nil {
			return nil, fmt.Errorf("failed to parse header rule %s: %w", key, err)
		}

		results[strings.ToLower(key)] = *rule
	}

	return results, nil
}

// Validate checks if the request satisfies the security rule.
func (hr RelyAuthHeaderRules) Validate(body *AuthenticateRequestData) error {
	if len(hr) > 0 && len(body.Headers) == 0 {
		return fmt.Errorf("%w: headers are required", ErrInvalidHeader)
	}

	for key, rule := range hr {
		value, ok := body.Headers[key]
		if !ok {
			return fmt.Errorf("%w: value of header %s does not exist", ErrInvalidHeader, key)
		}

		if !rule.IsValid(value) {
			return fmt.Errorf(
				"%w: value of header %s does not satisfy security rules",
				ErrInvalidHeader,
				key,
			)
		}
	}

	return nil
}

func regexpMatchersFromConfig(
	list *goenvconf.EnvStringSlice,
	getEnvFunc goenvconf.GetEnvFunc,
) ([]*goutils.RegexpMatcher, error) {
	if list == nil {
		return nil, nil
	}

	if getEnvFunc == nil {
		getEnvFunc = goenvconf.GetOSEnv
	}

	rawExpressions, err := list.GetCustom(getEnvFunc)
	if err != nil {
		return nil, fmt.Errorf("failed to get matcher rules: %w", err)
	}

	if len(rawExpressions) == 0 {
		return nil, nil
	}

	matchers := make([]*goutils.RegexpMatcher, len(rawExpressions))

	for i, expr := range rawExpressions {
		re, err := goutils.NewRegexpMatcher(expr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse matcher rule: %w", err)
		}

		matchers[i] = re
	}

	return matchers, nil
}
