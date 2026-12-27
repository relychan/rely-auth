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

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/relychan/rely-auth/auth/authmode"
	"github.com/stretchr/testify/assert"
)

func TestHandlers_RemoteAddr(t *testing.T) {
	authenticator := &mockAuthenticator{}
	ddn := NewHasuraDDNAuthHookHandler(authenticator)
	hge := NewHasuraGraphQLEngineAuthHookHandler(authenticator)

	testCases := []struct {
		Name    string
		Method  string
		Handler http.HandlerFunc
	}{
		{Name: "ddn_get", Method: http.MethodGet, Handler: ddn.Get},
		{Name: "ddn_post", Method: http.MethodPost, Handler: ddn.Post},
		{Name: "hasura_get", Method: http.MethodGet, Handler: hge.Get},
		{Name: "hasura_post", Method: http.MethodPost, Handler: hge.Post},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			authenticator.remoteAddr = ""

			request := httptest.NewRequest(tc.Method, "/auth", strings.NewReader(`{"headers":{}}`))
			request.Header.Set("Content-Type", "application/json")
			request.RemoteAddr = "10.1.2.3:4567"

			recorder := httptest.NewRecorder()
			tc.Handler(recorder, request)

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, "10.1.2.3:4567", authenticator.remoteAddr)
		})
	}
}

// mockAuthenticator accepts every request and records its remote address.
type mockAuthenticator struct {
	remoteAddr string
}

func (m *mockAuthenticator) Authenticate(
	_ context.Context,
	body *authmode.AuthenticateRequestData,
) (authmode.AuthenticatedOutput, error) {
	m.remoteAddr = body.RemoteAddr

	return authmode.AuthenticatedOutput{
		SessionVariables: map[string]any{authmode.XHasuraRole: "user"},
	}, nil
}
