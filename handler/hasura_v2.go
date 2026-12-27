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
	"log/slog"
	"net/http"
	"strings"

	"github.com/hasura/gotel"
	"github.com/relychan/gohttps/httputils"
	"github.com/relychan/rely-auth/auth/authmode"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// HasuraGraphQLEngineAuthHookHandler implements an HTTP handler for auth webhook of Hasura GraphQL Engine v1 and v2.
type HasuraGraphQLEngineAuthHookHandler struct {
	authenticator authmode.Authenticator
}

// NewHasuraGraphQLEngineAuthHookHandler creates a auth hook handler for Hasura GraphQL Engine v1 and v2.
func NewHasuraGraphQLEngineAuthHookHandler(
	authenticator authmode.Authenticator,
) *HasuraGraphQLEngineAuthHookHandler {
	return &HasuraGraphQLEngineAuthHookHandler{
		authenticator: authenticator,
	}
}

// Get handles the auth hook with GET method.
func (handler *HasuraGraphQLEngineAuthHookHandler) Get(w http.ResponseWriter, r *http.Request) {
	span := trace.SpanFromContext(r.Context())
	body := newAuthenticateGETBody(r)

	handler.handle(w, r, span, body)
}

// Post handles the auth hook with POST method.
func (handler *HasuraGraphQLEngineAuthHookHandler) Post(w http.ResponseWriter, r *http.Request) {
	span := trace.SpanFromContext(r.Context())

	body, decoded := httputils.DecodeRequestBody[authmode.AuthenticateRequestData](w, r, span)
	if !decoded {
		return
	}

	body.Headers = makeLowerCaseHeaders(body.Headers)
	body.RemoteAddr = r.RemoteAddr

	handler.handle(w, r, span, body)
}

func (handler *HasuraGraphQLEngineAuthHookHandler) handle(
	w http.ResponseWriter,
	r *http.Request,
	span trace.Span,
	body *authmode.AuthenticateRequestData,
) {
	logger := gotel.GetRequestLogger(r)

	authOutput, err := handler.authenticator.Authenticate(r.Context(), body)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)

		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	serializedVariables, err := authmode.SerializeSessionVariablesHasuraGraphQLEngine(
		authOutput.SessionVariables,
	)
	if err != nil {
		span.SetStatus(codes.Error, "failed to serialize session variables")
		span.RecordError(err)

		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	hasuraRole, ok := serializedVariables[authmode.XHasuraRole]
	if !ok || hasuraRole == "" {
		span.SetStatus(codes.Error, "x-hasura-role session variable is empty")

		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	err = httputils.WriteResponseJSON(w, http.StatusOK, serializedVariables)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)

		logger.Error("failed to write response", slog.String("error", err.Error()))
	}
}

func makeLowerCaseHeaders(input map[string]string) map[string]string {
	if len(input) == 0 {
		return input
	}

	lcHeaders := make(map[string]string, len(input))

	for key, value := range input {
		lcHeaders[strings.ToLower(key)] = value
	}

	return lcHeaders
}
