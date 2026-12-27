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

package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/go-jose/go-jose/v4/testutils/require"
	"github.com/hasura/goenvconf"
	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/relychan/gotransform/jmes"
	"github.com/relychan/rely-auth/auth/authmode"
	"github.com/stretchr/testify/assert"
)

const testHMACKey = "my-secret-key-for-testing-at-least-32-bytes-long"

func TestJWTAuthenticator_Authenticate_ForgedTokensDoNotFetchKeys(t *testing.T) {
	t.Cleanup(ResetJWKStore)

	publicKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	forgedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var fetches atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{KeyID: "a", Algorithm: string(jose.RS256), Key: &publicKey.PublicKey},
		}})
	}))
	defer server.Close()

	authenticator := newTestAuthenticator(t, newTestConfig(
		JWTKey{JWKFromURL: new(goenvconf.NewEnvStringValue(server.URL))}, "Authorization", "Bearer"))

	for _, keyID := range []string{"a", "unknown"} {
		token := signTestToken(t, jose.RS256, jose.JSONWebKey{KeyID: keyID, Key: forgedKey}, newTestClaims())

		for range 10 {
			_, err := authenticator.Authenticate(t.Context(), &authmode.AuthenticateRequestData{
				Headers: map[string]string{"authorization": "Bearer " + token},
			})
			assert.Error(t, err)
		}
	}

	assert.Equal(t, int32(1), fetches.Load())
}

func TestJWTAuthenticator_Authenticate_MultipleTokenLocations(t *testing.T) {
	key := JWTKey{Algorithm: jose.HS256, Key: new(goenvconf.NewEnvStringValue(testHMACKey))}
	authenticator := newTestAuthenticator(t,
		newTestConfig(key, "Authorization", "Bearer"),
		newTestConfig(key, "X-Token", ""),
	)
	token := signTestToken(t, jose.HS256, []byte(testHMACKey), newTestClaims())

	// The result must not depend on the iteration order of token locations.
	for range 50 {
		result, err := authenticator.Authenticate(t.Context(), &authmode.AuthenticateRequestData{
			Headers: map[string]string{"authorization": "Basic abc", "x-token": token},
		})
		require.NoError(t, err)
		assert.Equal(t, "user-1", result.SessionVariables["x-hasura-user-id"])

		_, err = authenticator.Authenticate(t.Context(), &authmode.AuthenticateRequestData{
			Headers: map[string]string{"authorization": "Bearer malformed"},
		})
		assert.ErrorContains(t, err, "failed to parse signed token")
	}
}

func TestJWTAuthenticator_Authenticate_MissingExpiration(t *testing.T) {
	config := newTestConfig(
		JWTKey{Algorithm: jose.HS256, Key: new(goenvconf.NewEnvStringValue(testHMACKey))},
		"Authorization", "Bearer")
	body := &authmode.AuthenticateRequestData{
		Headers: map[string]string{
			"authorization": "Bearer " + signTestToken(t, jose.HS256, []byte(testHMACKey), jwt.Claims{Subject: "user-1"}),
		},
	}

	t.Run("rejected_by_default", func(t *testing.T) {
		_, err := newTestAuthenticator(t, config).Authenticate(t.Context(), body)
		assert.Error(t, err)
	})

	t.Run("accepted_if_allowed", func(t *testing.T) {
		config.AllowMissingExpiration = true

		_, err := newTestAuthenticator(t, config).Authenticate(t.Context(), body)
		require.NoError(t, err)
	})
}

func newTestConfig(key JWTKey, header string, scheme string) RelyAuthJWTConfig {
	return RelyAuthJWTConfig{
		Mode:          authmode.AuthModeJWT,
		TokenLocation: authscheme.TokenLocation{In: authscheme.InHeader, Name: header, Scheme: scheme},
		Key:           key,
		ClaimsConfig: JWTClaimsConfig{
			Locations: map[string]jmes.FieldMappingEntryConfig{"x-hasura-user-id": {Path: new("sub")}},
		},
	}
}

func newTestClaims() jwt.Claims {
	return jwt.Claims{Subject: "user-1", Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}
}

func newTestAuthenticator(t *testing.T, configs ...RelyAuthJWTConfig) *JWTAuthenticator {
	t.Helper()

	authenticator := NewJWTAuthenticator(authmode.NewRelyAuthenticatorOptions())
	t.Cleanup(func() { _ = authenticator.Close() })

	for _, config := range configs {
		require.NoError(t, authenticator.Add(t.Context(), config, nil))
	}

	return authenticator
}

func signTestToken(t *testing.T, algorithm jose.SignatureAlgorithm, key any, claims jwt.Claims) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, nil)
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)

	return token
}
