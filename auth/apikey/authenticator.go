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

// Package apikey implements the API key auth mode.
package apikey

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/relychan/goutils"
	"github.com/relychan/rely-auth/auth/authmode"
)

var errAPIKeyNotMatched = errors.New("api key does not match")

// APIKeyAuthenticator implements the authenticator with API key.
type APIKeyAuthenticator struct {
	id            string
	tokenLocation authscheme.TokenLocation
	// cached session variables
	sessionVariables map[string]any
	// Value of the static API key to be compared.
	value string
}

var (
	_ authmode.RelyAuthenticator  = (*APIKeyAuthenticator)(nil)
	_ authmode.CredentialDetector = (*APIKeyAuthenticator)(nil)
)

// NewAPIKeyAuthenticator creates an API key authenticator instance.
func NewAPIKeyAuthenticator(
	config *RelyAuthAPIKeyConfig,
	options authmode.RelyAuthenticatorOptions,
) (*APIKeyAuthenticator, error) {
	tokenLocation, err := authmode.ValidateTokenLocation(config.TokenLocation)
	if err != nil {
		return nil, err
	}

	config.TokenLocation = tokenLocation
	getEnvFunc := options.GetEnvFunc()

	value, err := config.Value.GetCustom(getEnvFunc)
	if err != nil {
		return nil, err
	}

	if value == "" {
		return nil, authmode.ErrAuthConfigValueRequired
	}

	sessionVariables := make(map[string]any)

	for key, envValue := range config.SessionVariables {
		v, err := envValue.GetCustom(getEnvFunc)
		if err != nil {
			return nil, fmt.Errorf(
				"auth mode: %s; id: %s; error: failed to load session variable %s: %w",
				authmode.AuthModeAPIKey,
				config.ID,
				key,
				err,
			)
		}

		sessionVariables[key] = v
	}

	result := &APIKeyAuthenticator{
		id:               config.ID,
		tokenLocation:    config.TokenLocation,
		sessionVariables: sessionVariables,
		value:            value,
	}

	return result, nil
}

// Equal checks if the target value is equal.
func (aka APIKeyAuthenticator) Equal(target APIKeyAuthenticator) bool {
	return aka.id == target.id &&
		aka.tokenLocation.Equal(target.tokenLocation) &&
		aka.value == target.value &&
		goutils.EqualMap(aka.sessionVariables, target.sessionVariables, true)
}

// IDs returns identities of this authenticator.
func (aka *APIKeyAuthenticator) IDs() []string {
	return []string{aka.id}
}

// Mode returns the auth mode of the current authenticator.
func (*APIKeyAuthenticator) Mode() authmode.AuthMode {
	return authmode.AuthModeAPIKey
}

// Close handles the resources cleaning.
func (*APIKeyAuthenticator) Close() error {
	return nil
}

// HasCredential checks if the request carries an API key, valid or not.
func (aka *APIKeyAuthenticator) HasCredential(body *authmode.AuthenticateRequestData) bool {
	return authmode.HasTokenAtLocation(body, &aka.tokenLocation)
}

// Authenticate validates and authenticates the token from the auth webhook request.
func (aka *APIKeyAuthenticator) Authenticate(
	_ context.Context,
	body *authmode.AuthenticateRequestData,
) (authmode.AuthenticatedOutput, error) {
	result := authmode.AuthenticatedOutput{
		ID:   aka.id,
		Mode: aka.Mode(),
	}

	rawToken, err := authmode.FindAuthTokenByLocation(body, &aka.tokenLocation)
	if err != nil {
		return result, err
	}

	// Compare digests in constant time, so that the duration reveals neither the content nor the length of the key.
	tokenDigest := sha256.Sum256([]byte(rawToken))
	valueDigest := sha256.Sum256([]byte(aka.value))

	if subtle.ConstantTimeCompare(tokenDigest[:], valueDigest[:]) != 1 {
		return result, errAPIKeyNotMatched
	}

	result.SessionVariables = aka.sessionVariables

	return result, nil
}
