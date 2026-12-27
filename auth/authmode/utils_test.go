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
	"testing"

	"github.com/go-jose/go-jose/v4/testutils/require"
	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/stretchr/testify/assert"
)

func TestFindAuthTokenByLocation(t *testing.T) {
	testCases := []struct {
		Name     string
		Body     AuthenticateRequestData
		Location authscheme.TokenLocation
		Expected string
		Error    string
	}{
		{
			Name: "bearer",
			Body: AuthenticateRequestData{
				Headers: map[string]string{
					"authorization": "Bearer randomsecret",
				},
			},
			Location: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "Authorization",
				Scheme: "bearer",
			},
			Expected: "randomsecret",
		},
		{
			Name: "header_without_scheme",
			Body: AuthenticateRequestData{
				Headers: map[string]string{
					"x-api-key": "mysecret",
				},
			},
			Location: authscheme.TokenLocation{
				In:   authscheme.InHeader,
				Name: "X-API-Key",
			},
			Expected: "mysecret",
		},
		{
			Name: "query_parameter",
			Body: AuthenticateRequestData{
				URL: "/api/data?token=querytoken&other=value",
			},
			Location: authscheme.TokenLocation{
				In:   authscheme.InQuery,
				Name: "token",
			},
			Expected: "querytoken",
		},
		{
			Name: "cookie",
			Body: AuthenticateRequestData{
				Headers: map[string]string{
					"cookie": "session=abc123; token=cookietoken",
				},
			},
			Location: authscheme.TokenLocation{
				In:   authscheme.InCookie,
				Name: "token",
			},
			Expected: "cookietoken",
		},
		{
			Name: "token_not_found",
			Body: AuthenticateRequestData{
				Headers: map[string]string{},
			},
			Location: authscheme.TokenLocation{
				In:   authscheme.InHeader,
				Name: "Authorization",
			},
			Error: ErrAuthTokenNotFound.Error(),
		},
		{
			Name: "wrong_scheme",
			Body: AuthenticateRequestData{
				Headers: map[string]string{
					"authorization": "Basic dXNlcjpwYXNz",
				},
			},
			Location: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "Authorization",
				Scheme: "bearer",
			},
			Expected: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			location, err := ValidateTokenLocation(tc.Location)
			require.NoError(t, err)

			result, err := FindAuthTokenByLocation(&tc.Body, &location)
			if tc.Error != "" {
				assert.ErrorContains(t, err, tc.Error)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.Expected, result)
		})
	}
}

func TestValidateTokenLocation(t *testing.T) {
	testCases := []struct {
		Name        string
		Location    authscheme.TokenLocation
		Expected    authscheme.TokenLocation
		ExpectError string
	}{
		{
			Name: "valid_header",
			Location: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "Authorization",
				Scheme: "Bearer",
			},
			Expected: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "authorization",
				Scheme: "bearer",
			},
		},
		{
			Name: "empty_name",
			Location: authscheme.TokenLocation{
				In: authscheme.InHeader,
			},
			ExpectError: authscheme.ErrLocationNameRequired.Error(),
		},
		{
			Name: "trim_whitespace",
			Location: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "  X-API-Key  ",
				Scheme: "  Bearer  ",
			},
			Expected: authscheme.TokenLocation{
				In:     authscheme.InHeader,
				Name:   "x-api-key",
				Scheme: "bearer",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			result, err := ValidateTokenLocation(tc.Location)
			if tc.ExpectError != "" {
				assert.ErrorContains(t, err, tc.ExpectError)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.Expected, result)
			}
		})
	}
}

func TestSerializeSessionVariablesHasuraGraphQLEngine(t *testing.T) {
	testCases := []struct {
		Name        string
		Input       map[string]any
		Expected    map[string]string
		ExpectError bool
	}{
		{
			Name: "simple_string",
			Input: map[string]any{
				"x-hasura-role": "admin",
			},
			Expected: map[string]string{
				"x-hasura-role": "admin",
			},
		},
		{
			Name: "array_of_strings",
			Input: map[string]any{
				"x-hasura-allowed-roles": []any{"admin", "user"},
			},
			Expected: map[string]string{
				"x-hasura-allowed-roles": "{admin,user}",
			},
		},
		{
			Name: "mixed_types",
			Input: map[string]any{
				"x-hasura-user-id": "123",
				"x-hasura-role":    "user",
				"x-hasura-org-id":  456,
			},
			Expected: map[string]string{
				"x-hasura-user-id": "123",
				"x-hasura-role":    "user",
				"x-hasura-org-id":  "456",
			},
		},
		{
			Name: "nested_object",
			Input: map[string]any{
				"x-hasura-metadata": map[string]any{
					"foo": "bar",
				},
			},
			Expected: map[string]string{
				"x-hasura-metadata": `{"foo":"bar"}`,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			result, err := SerializeSessionVariablesHasuraGraphQLEngine(tc.Input)
			if tc.ExpectError {
				assert.True(t, err != nil)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.Expected, result)
			}
		})
	}
}

func TestSerializeSessionVariablesHasuraGraphQLEngine_ArrayEscaping(t *testing.T) {
	testCases := []struct {
		Name     string
		Input    []any
		Expected string
	}{
		{Name: "simple_values_are_not_quoted", Input: []any{"a", "b-1", 2, true}, Expected: `{a,b-1,2,true}`},
		{Name: "uuid_and_email", Input: []any{"6ba7b810-9dad-11d1-80b4-00c04fd430c8", "a@b.c"}, Expected: `{6ba7b810-9dad-11d1-80b4-00c04fd430c8,a@b.c}`},
		{Name: "comma", Input: []any{"a,b"}, Expected: `{"a,b"}`},
		{Name: "braces", Input: []any{"{a}", "b}"}, Expected: `{"{a}","b}"}`},
		{Name: "quote_and_backslash", Input: []any{`a","b`, `c\`}, Expected: `{"a\",\"b","c\\"}`},
		{Name: "whitespace", Input: []any{" a", "b c", "d\n"}, Expected: "{\" a\",\"b c\",\"d\n\"}"},
		{Name: "null_string", Input: []any{"NULL", "null"}, Expected: `{"NULL","null"}`},
		{Name: "null_value_is_not_quoted", Input: []any{"a", nil}, Expected: `{a,null}`},
		{Name: "nested_arrays", Input: []any{[]any{"a", "b,c"}, []any{"d"}}, Expected: `{{a,"b,c"},{d}}`},
		{Name: "object", Input: []any{map[string]any{"a": "b"}}, Expected: `{"{\"a\":\"b\"}"}`},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			result, err := SerializeSessionVariablesHasuraGraphQLEngine(map[string]any{"x-hasura-values": tc.Input})
			require.NoError(t, err)
			assert.Equal(t, tc.Expected, result["x-hasura-values"])
		})
	}
}
