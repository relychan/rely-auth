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

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/go-jose/go-jose/v4/testutils/require"
	"github.com/hasura/goenvconf"
	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/relychan/gotransform/jmes"
	"github.com/relychan/rely-auth/auth/apikey"
	"github.com/relychan/rely-auth/auth/authmode"
	authjwt "github.com/relychan/rely-auth/auth/jwt"
	"github.com/relychan/rely-auth/auth/noauth"
	"github.com/relychan/rely-auth/auth/webhook"
	"github.com/stretchr/testify/assert"
)

func TestNewComposedAuthenticator(t *testing.T) {
	ca := NewComposedAuthenticator([]authmode.RelyAuthenticator{})
	assert.Equal(t, ca.Mode(), authmode.AuthModeFallback)
}

func TestFallbackAuthenticator_NoAuthFallback(t *testing.T) {
	const hmacKey = "my-secret-key-for-testing-at-least-32-bytes-long"

	webhookServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer webhookServer.Close()

	apiKeyMode := NewRelyAuthMode(&apikey.RelyAuthAPIKeyConfig{
		Mode:          authmode.AuthModeAPIKey,
		TokenLocation: authscheme.TokenLocation{In: authscheme.InHeader, Name: "X-API-Key"},
		Value:         goenvconf.NewEnvStringValue("secret"),
	})
	jwtMode := NewRelyAuthMode(&authjwt.RelyAuthJWTConfig{
		Mode:          authmode.AuthModeJWT,
		TokenLocation: authscheme.TokenLocation{In: authscheme.InCookie, Name: "session"},
		Key: authjwt.JWTKey{
			Algorithm: jose.HS256,
			Key:       new(goenvconf.NewEnvStringValue(hmacKey)),
		},
		ClaimsConfig: authjwt.JWTClaimsConfig{
			Locations: map[string]jmes.FieldMappingEntryConfig{"x-hasura-role": {Path: new("role")}},
		},
	})
	webhookMode := NewRelyAuthMode(
		webhook.NewRelyAuthWebhookConfig(goenvconf.NewEnvStringValue(webhookServer.URL), http.MethodGet))
	noAuthMode := NewRelyAuthMode(&noauth.RelyAuthNoAuthConfig{Mode: authmode.AuthModeNoAuth})

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(hmacKey)}, nil)
	require.NoError(t, err)

	expiredToken, err := jwt.Signed(signer).Claims(jwt.Claims{
		Expiry: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
	}).Serialize()
	require.NoError(t, err)

	allModes := []RelyAuthMode{apiKeyMode, jwtMode, webhookMode, noAuthMode}

	testCases := []struct {
		Name     string
		Modes    []RelyAuthMode
		Headers  map[string]string
		Rejected bool
	}{
		{Name: "no_credential", Modes: allModes},
		{Name: "unrelated_cookie", Modes: allModes, Headers: map[string]string{"cookie": "theme=dark"}},
		{Name: "empty_authorization", Modes: allModes, Headers: map[string]string{"authorization": " "}},
		{
			Name: "explicit_no_auth_mode", Modes: allModes,
			Headers: map[string]string{"authorization": "Bearer x", authmode.XRelyAuthMode: "noAuth"},
		},
		{
			Name: "only_no_auth_configured", Modes: []RelyAuthMode{noAuthMode},
			Headers: map[string]string{"authorization": "Bearer x"},
		},
		{
			Name: "invalid_api_key", Modes: allModes,
			Headers: map[string]string{"x-api-key": "wrong"}, Rejected: true,
		},
		{
			Name: "expired_jwt", Modes: allModes,
			Headers: map[string]string{"cookie": "session=" + expiredToken}, Rejected: true,
		},
		{
			Name: "authorization_rejected_by_webhook", Modes: []RelyAuthMode{webhookMode, noAuthMode},
			Headers: map[string]string{"authorization": "Bearer x"}, Rejected: true,
		},
		{
			Name: "authorization_not_used_by_any_mode", Modes: []RelyAuthMode{apiKeyMode, noAuthMode},
			Headers: map[string]string{"authorization": "Basic x"}, Rejected: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			manager, err := NewRelyAuthManager(t.Context(), &RelyAuthConfig{
				Definition: RelyAuthDefinition{Modes: tc.Modes},
			})
			require.NoError(t, err)
			defer manager.Close()

			result, err := manager.Authenticate(t.Context(), &authmode.AuthenticateRequestData{Headers: tc.Headers})
			if tc.Rejected {
				assert.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, authmode.AuthModeNoAuth, result.Mode)
		})
	}
}
