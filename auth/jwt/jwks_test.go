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
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/testutils/require"
	"github.com/hasura/goenvconf"
	"github.com/relychan/gotransform/jmes"
	"github.com/relychan/rely-auth/auth/authmode"
	"github.com/stretchr/testify/assert"
)

func TestReloadJWKS(t *testing.T) {
	// Other tests may leave key sets of closed servers in the global store.
	ResetJWKStore()
	t.Cleanup(ResetJWKStore)

	defer CloseJWKS()

	callCount := 0

	// Generate a real RSA key for the JWKS
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwk := jose.JSONWebKey{
		KeyID:     "test-key-1",
		Algorithm: string(jose.RS256),
		Use:       "sig",
		Key:       &privateKey.PublicKey,
	}

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{jwk},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(jwks)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	config := &RelyAuthJWTConfig{
		Mode: authmode.AuthModeJWT,
		Key: JWTKey{
			JWKFromURL: new(goenvconf.NewEnvStringValue(server.URL)),
		},
		ClaimsConfig: JWTClaimsConfig{
			Locations: map[string]jmes.FieldMappingEntryConfig{
				"x-hasura-user-id": {Path: new("sub")},
			},
		},
	}

	keyset, err := NewJWTKeySet(context.TODO(), config, nil, authmode.RelyAuthenticatorOptions{})
	require.NoError(t, err)
	defer keyset.Close()

	initialCallCount := callCount

	err = ReloadJWKS(context.TODO())
	require.NoError(t, err)
	assert.True(t, callCount > initialCallCount)
}

func TestJWKS_VerifySignature_KeyRotation(t *testing.T) {
	t.Cleanup(ResetJWKStore)

	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var (
		current atomic.Pointer[jose.JSONWebKey]
		fetches atomic.Int32
	)

	current.Store(&jose.JSONWebKey{KeyID: "old", Algorithm: string(jose.RS256), Key: &oldKey.PublicKey})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*current.Load()}})
	}))
	defer server.Close()

	jwks, err := RegisterJWKS(t.Context(), server.URL)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       jose.JSONWebKey{KeyID: "new", Key: newKey},
	}, nil)
	require.NoError(t, err)

	jws, err := signer.Sign([]byte(`{}`))
	require.NoError(t, err)

	current.Store(&jose.JSONWebKey{KeyID: "new", Algorithm: string(jose.RS256), Key: &newKey.PublicKey})

	// The initial fetch has just happened, so the key set must not be fetched again.
	_, err = jwks.VerifySignature(t.Context(), jws)
	assert.ErrorIs(t, err, ErrJWTVerificationFailed)
	assert.Equal(t, int32(1), fetches.Load())

	jwks.lastFetchedAt.Store(new(time.Now().Add(-jwksRefreshCooldown)))

	// A canceled request fails without affecting the next one.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	_, _ = jwks.VerifySignature(canceledCtx, jws)

	_, err = jwks.VerifySignature(t.Context(), jws)
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load())
}
