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

// Package jwt implements the authenticator for the JWT auth mode
package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/relychan/gohttpc"
	"github.com/relychan/rely-auth/auth/authmetrics"
	"github.com/relychan/rely-auth/auth/authmode"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var authModeAttr = attribute.String("auth.mode", string(authmode.AuthModeJWT))

// JWTAuthenticator implements the authenticator with JWT key.
type JWTAuthenticator struct {
	ids     []string
	keySets map[string][]*JWTKeySet
	options authmode.RelyAuthenticatorOptions
}

var (
	_ authmode.RelyAuthenticator  = (*JWTAuthenticator)(nil)
	_ authmode.CredentialDetector = (*JWTAuthenticator)(nil)
)

// NewJWTAuthenticator creates a JWT authenticator instance.
func NewJWTAuthenticator(options authmode.RelyAuthenticatorOptions) *JWTAuthenticator {
	if options.HTTPClient == nil {
		options.HTTPClient = gohttpc.NewClient()
	}

	result := &JWTAuthenticator{
		options: options,
	}

	return result
}

// Mode returns the auth mode of the current authenticator.
func (*JWTAuthenticator) Mode() authmode.AuthMode {
	return authmode.AuthModeJWT
}

// IDs returns identities of this authenticator.
func (ja *JWTAuthenticator) IDs() []string {
	return ja.ids
}

// Close handles the resources cleaning.
func (ja *JWTAuthenticator) Close() error {
	errs := []error{}

	for _, groups := range ja.keySets {
		for _, keyset := range groups {
			err := keyset.Close()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", keyset.config.ID, err))
			}
		}
	}

	return errors.Join(errs...)
}

// Equal checks if the target value is equal.
func (ja JWTAuthenticator) Equal(target JWTAuthenticator) bool {
	if ja.keySets == nil && target.keySets == nil {
		return true
	}

	if len(ja.keySets) != len(target.keySets) {
		return false
	}

	for groupKey, groupLeft := range ja.keySets {
		groupRight, ok := target.keySets[groupKey]
		if !ok {
			return false
		}

		if len(groupLeft) != len(groupRight) {
			return false
		}

		if len(groupLeft) == 0 {
			continue
		}

		for i, ksLeft := range groupLeft {
			ksRight := groupRight[i]

			if !ksLeft.Equal(ksRight) {
				return false
			}
		}
	}

	return true
}

// HasCredential checks if the request carries a token at any configured location, valid or not.
func (ja *JWTAuthenticator) HasCredential(body *authmode.AuthenticateRequestData) bool {
	for _, group := range ja.keySets {
		if len(group) == 0 {
			continue
		}

		if authmode.HasTokenAtLocation(body, &group[0].GetConfig().TokenLocation) {
			return true
		}
	}

	return false
}

// Authenticate validates and authenticates the token from the auth webhook request.
func (ja *JWTAuthenticator) Authenticate(
	ctx context.Context,
	body *authmode.AuthenticateRequestData,
) (authmode.AuthenticatedOutput, error) {
	return Authenticate(ctx, body, ja.keySets, ja.options)
}

// Add a new JWT authenticator from config.
func (ja *JWTAuthenticator) Add(
	ctx context.Context,
	config RelyAuthJWTConfig,
	securityRules *authmode.RelyAuthSecurityRules,
) error {
	tokenLocation, err := authmode.ValidateTokenLocation(config.TokenLocation)
	if err != nil {
		return err
	}

	config.TokenLocation = tokenLocation

	groupKey := strings.Join([]string{
		string(tokenLocation.In),
		tokenLocation.Name,
		tokenLocation.Scheme,
	},
		":")

	if ja.keySets == nil {
		ja.keySets = map[string][]*JWTKeySet{}
	}

	keySet, err := NewJWTKeySet(ctx, &config, securityRules, ja.options)
	if err != nil {
		return err
	}

	ja.keySets[groupKey] = append(ja.keySets[groupKey], keySet)
	ja.ids = append(ja.ids, config.ID)

	return nil
}

// Authenticate validates and authenticates the token from the auth webhook request.
func Authenticate(
	ctx context.Context,
	body *authmode.AuthenticateRequestData,
	keySets map[string][]*JWTKeySet,
	options authmode.RelyAuthenticatorOptions,
) (authmode.AuthenticatedOutput, error) {
	output := authmode.AuthenticatedOutput{
		Mode: authmode.AuthModeJWT,
	}

	desiredAuthID := body.Headers[authmode.XRelyAuthID]
	desiredRole := body.Headers[authmode.XHasuraRole]

	var parseErr error

	// Sort keys so that the result doesn't depend on the random iteration order of maps.
	for _, groupKey := range slices.Sorted(maps.Keys(keySets)) {
		group := keySets[groupKey]
		if len(group) == 0 {
			continue
		}

		tokenLocation := group[0].GetConfig().TokenLocation

		rawToken, err := authmode.FindAuthTokenByLocation(body, &tokenLocation)
		if err != nil {
			// can not find token, skip this keyset
			continue
		}

		algorithms := []jose.SignatureAlgorithm{}

		for _, keyset := range group {
			algorithms = append(algorithms, keyset.GetSignatureAlgorithms()...)
		}

		slices.Sort(algorithms)
		algorithms = slices.Compact(algorithms)

		sig, err := jose.ParseSignedCompact(rawToken, algorithms)
		if err != nil {
			// The value may belong to another auth mode. Try the next token location.
			parseErr = fmt.Errorf("failed to parse signed token: %w", err)

			continue
		}

		var claims jwt.Claims

		err = json.Unmarshal(sig.UnsafePayloadWithoutVerification(), &claims)
		if err != nil {
			parseErr = fmt.Errorf("failed to decode jwt payload: %w", err)

			continue
		}

		metrics := authmetrics.GetRelyAuthMetrics()

		for _, key := range group {
			if desiredAuthID != "" {
				if key.config.ID != desiredAuthID {
					continue
				}
			}

			verifiedBytes, err := verifyClaims(ctx, key, body, &claims, sig)
			if err != nil {
				metrics.AuthModeTotalRequests.Add(
					ctx,
					1,
					metric.WithAttributeSet(
						attribute.NewSet(
							append(
								slices.Clip(options.CustomAttributes),
								authmetrics.AuthStatusFailedAttribute,
								authModeAttr,
								attribute.String("auth.id", key.config.ID),
							)...),
					),
				)

				// if the user specifies this authenticator ID, terminate the loop.
				if desiredAuthID != "" {
					output.ID = key.config.ID

					break
				}

				// continue to verify the claims with the next keyset
				continue
			}

			output.ID = key.config.ID

			sessionVariables, err := key.TransformClaims(verifiedBytes, desiredRole)
			if err != nil {
				return output, fmt.Errorf("failed to transform claims: %w", err)
			}

			output.SessionVariables = sessionVariables

			return output, nil
		}
	}

	if parseErr != nil {
		return output, parseErr
	}

	return output, authmode.ErrAuthTokenNotFound
}

func verifyClaims(
	ctx context.Context,
	key *JWTKeySet,
	body *authmode.AuthenticateRequestData,
	claims *jwt.Claims,
	sig *jose.JSONWebSignature,
) ([]byte, error) {
	err := key.ValidateSecurityRules(body)
	if err != nil {
		return nil, err
	}

	err = key.ValidateClaims(claims)
	if err != nil {
		return nil, err
	}

	return key.VerifySignature(ctx, sig)
}
