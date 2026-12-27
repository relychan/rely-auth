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
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/testutils/require"
	"github.com/hasura/goenvconf"
	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/relychan/rely-auth/auth/apikey"
	"github.com/relychan/rely-auth/auth/authmode"
	authjwt "github.com/relychan/rely-auth/auth/jwt"
	"github.com/relychan/rely-auth/auth/noauth"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/attribute"
)

func TestNewRelyAuthManager(t *testing.T) {
	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				NewRelyAuthMode(&noauth.RelyAuthNoAuthConfig{
					Mode: authmode.AuthModeNoAuth,
					SessionVariables: map[string]goenvconf.EnvAny{
						"x-hasura-role": goenvconf.NewEnvAnyValue("anonymous"),
					},
				}),
			},
		},
	}

	manager, err := NewRelyAuthManager(context.TODO(), config)
	require.NoError(t, err)
	assert.True(t, manager != nil)

	err = manager.Close()
	require.NoError(t, err)
}

func TestRelyAuthManager_Authenticate_NoAuth(t *testing.T) {
	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				{
					RelyAuthModeInterface: &noauth.RelyAuthNoAuthConfig{
						Mode: authmode.AuthModeNoAuth,
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("guest"),
						},
					},
				},
			},
		},
	}

	manager, err := NewRelyAuthManager(context.TODO(), config)
	require.NoError(t, err)
	defer manager.Close()

	result, err := manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{},
	})
	require.NoError(t, err)
	assert.Equal(t, authmode.AuthenticatedOutput{
		ID:               "0",
		Mode:             authmode.AuthModeNoAuth,
		SessionVariables: map[string]any{"x-hasura-role": string("guest")},
	}, result)
}

func TestRelyAuthManager_Authenticate_APIKey(t *testing.T) {
	apiKey := "test-secret-key"
	t.Setenv("TEST_API_KEY", apiKey)

	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				{
					RelyAuthModeInterface: &apikey.RelyAuthAPIKeyConfig{
						Mode: authmode.AuthModeAPIKey,
						TokenLocation: authscheme.TokenLocation{
							In:   authscheme.InHeader,
							Name: "Authorization",
						},
						Value: goenvconf.NewEnvStringVariable("TEST_API_KEY"),
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("admin"),
						},
					},
				},
			},
		},
	}

	manager, err := NewRelyAuthManager(context.TODO(), config)
	require.NoError(t, err)
	defer manager.Close()

	// Test successful authentication
	result, err := manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{
			"authorization": apiKey,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, authmode.AuthenticatedOutput{
		ID:               "0",
		Mode:             authmode.AuthModeAPIKey,
		SessionVariables: map[string]any{"x-hasura-role": string("admin")},
	}, result)

	// Test failed authentication
	_, err = manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{
			"authorization": "wrong-key",
		},
	})
	assert.ErrorContains(t, err, "Unauthorized")
}

func TestRelyAuthManager_Authenticate_Fallback(t *testing.T) {
	apiKey := "correct-key"
	t.Setenv("FALLBACK_API_KEY", apiKey)

	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				{
					RelyAuthModeInterface: &apikey.RelyAuthAPIKeyConfig{
						Mode: authmode.AuthModeAPIKey,
						TokenLocation: authscheme.TokenLocation{
							In:   authscheme.InHeader,
							Name: "Authorization",
						},
						Value: goenvconf.NewEnvStringVariable("FALLBACK_API_KEY"),
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("user"),
						},
					},
				},
				{
					RelyAuthModeInterface: &noauth.RelyAuthNoAuthConfig{
						Mode: authmode.AuthModeNoAuth,
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("anonymous"),
						},
					},
				},
			},
		},
	}

	manager, err := NewRelyAuthManager(context.TODO(), config)
	require.NoError(t, err)
	defer manager.Close()

	// Test fallback to noAuth when no token provided
	result, err := manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{},
	})
	require.NoError(t, err)
	assert.Equal(t, authmode.AuthenticatedOutput{
		ID:               "1",
		Mode:             authmode.AuthModeNoAuth,
		SessionVariables: map[string]any{"x-hasura-role": string("anonymous")},
	}, result)
}

func TestRelyAuthManager_WithOptions(t *testing.T) {
	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				{
					RelyAuthModeInterface: &noauth.RelyAuthNoAuthConfig{
						Mode:             authmode.AuthModeNoAuth,
						SessionVariables: map[string]goenvconf.EnvAny{},
					},
				},
			},
		},
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	manager, err := NewRelyAuthManager(context.TODO(), config, authmode.WithLogger(logger))
	require.NoError(t, err)
	assert.True(t, manager != nil)

	err = manager.Close()
	require.NoError(t, err)
}

func TestRelyAuthManager_MultipleAuthenticators(t *testing.T) {
	apiKey1 := "key1"
	apiKey2 := "key2"
	t.Setenv("API_KEY_1", apiKey1)
	t.Setenv("API_KEY_2", apiKey2)

	config := &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				{
					RelyAuthModeInterface: &apikey.RelyAuthAPIKeyConfig{
						ID:   "auth1",
						Mode: authmode.AuthModeAPIKey,
						TokenLocation: authscheme.TokenLocation{
							In:   authscheme.InHeader,
							Name: "X-API-Key-1",
						},
						Value: goenvconf.NewEnvStringVariable("API_KEY_1"),
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("service1"),
						},
					},
				},
				{
					RelyAuthModeInterface: &apikey.RelyAuthAPIKeyConfig{
						ID:   "auth2",
						Mode: authmode.AuthModeAPIKey,
						TokenLocation: authscheme.TokenLocation{
							In:   authscheme.InHeader,
							Name: "X-API-Key-2",
						},
						Value: goenvconf.NewEnvStringVariable("API_KEY_2"),
						SessionVariables: map[string]goenvconf.EnvAny{
							"x-hasura-role": goenvconf.NewEnvAnyValue("service2"),
						},
					},
				},
			},
		},
	}

	manager, err := NewRelyAuthManager(context.TODO(), config)
	require.NoError(t, err)
	defer manager.Close()

	// Test first authenticator
	result, err := manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{
			"x-api-key-1": apiKey1,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, authmode.AuthenticatedOutput{
		ID:   "auth1",
		Mode: authmode.AuthModeAPIKey,
		SessionVariables: map[string]any{
			"x-hasura-role": "service1",
		},
	}, result)

	// Test second authenticator
	result, err = manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
		Headers: map[string]string{
			"x-api-key-2": apiKey2,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, authmode.AuthenticatedOutput{
		ID:   "auth2",
		Mode: authmode.AuthModeAPIKey,
		SessionVariables: map[string]any{
			"x-hasura-role": "service2",
		},
	}, result)
}

func TestRelyAuthManager_RefreshProcess(t *testing.T) {
	manager, err := NewRelyAuthManager(context.TODO(), &RelyAuthConfig{})
	require.NoError(t, err)
	defer manager.Close()

	ctx, cancel := context.WithTimeout(context.TODO(), time.Second)
	defer cancel()

	manager.startReloadProcess(ctx, 1)
}

// This test detects data races only if it runs with the -race flag.
func TestRelyAuthManager_Authenticate_ConcurrentCustomAttributes(t *testing.T) {
	// Appending to a slice that has spare capacity writes to the shared array.
	attributes := make([]attribute.KeyValue, 0, 8)
	attributes = append(attributes, attribute.String("service", "test"))

	key := authjwt.JWTKey{
		Algorithm: jose.HS256,
		Key:       new(goenvconf.NewEnvStringValue("my-secret-key-for-testing-at-least-32-bytes-long")),
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.HS256,
		Key:       []byte("another-secret-key-for-testing-at-least-32-bytes"),
	}, nil)
	require.NoError(t, err)

	jws, err := signer.Sign([]byte(`{"exp":9761026354}`))
	require.NoError(t, err)

	token, err := jws.CompactSerialize()
	require.NoError(t, err)

	manager, err := NewRelyAuthManager(t.Context(), &RelyAuthConfig{
		Definition: RelyAuthDefinition{
			Modes: []RelyAuthMode{
				NewRelyAuthMode(&authjwt.RelyAuthJWTConfig{
					Mode:          authmode.AuthModeJWT,
					TokenLocation: authscheme.TokenLocation{In: authscheme.InHeader, Name: "X-Token"},
					Key:           key,
				}),
				NewRelyAuthMode(&noauth.RelyAuthNoAuthConfig{Mode: authmode.AuthModeNoAuth}),
			},
		},
	}, authmode.WithCustomAttributes(attributes))
	require.NoError(t, err)
	defer manager.Close()

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 20 {
				_, err := manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{})
				assert.NoError(t, err)

				_, err = manager.Authenticate(context.Background(), &authmode.AuthenticateRequestData{
					Headers: map[string]string{"x-token": token},
				})
				assert.Error(t, err)
			}
		})
	}

	wg.Wait()
}
