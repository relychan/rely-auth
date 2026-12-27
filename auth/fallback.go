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
	"errors"
	"log/slog"
	"slices"

	"github.com/hasura/gotel"
	"github.com/relychan/gohttpc/authc/authscheme"
	"github.com/relychan/goutils/httperror"
	"github.com/relychan/rely-auth/auth/authmetrics"
	"github.com/relychan/rely-auth/auth/authmode"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

var tracer = gotel.NewTracer("rely-auth")

// FallbackAuthenticator represents an authenticator that receives a list of authenticators and authenticates fallback in order.
type FallbackAuthenticator struct {
	Authenticators   []authmode.RelyAuthenticator
	CustomAttributes []attribute.KeyValue
}

var _ authmode.RelyAuthenticator = (*FallbackAuthenticator)(nil)

// NewComposedAuthenticator creates a new [ComposedAuthenticator] instance.
func NewComposedAuthenticator(authenticators []authmode.RelyAuthenticator) *FallbackAuthenticator {
	return &FallbackAuthenticator{
		Authenticators: authenticators,
	}
}

// Mode returns the auth mode of the current authenticator.
func (*FallbackAuthenticator) Mode() authmode.AuthMode {
	return authmode.AuthModeFallback
}

// Authenticate validates and authenticates the token from the auth webhook request.
func (a *FallbackAuthenticator) Authenticate(
	ctx context.Context,
	body *authmode.AuthenticateRequestData,
) (authmode.AuthenticatedOutput, error) {
	metrics := authmetrics.GetRelyAuthMetrics()
	logger := gotel.GetLogger(ctx)
	span := trace.SpanFromContext(ctx)
	desiredAuthMode := authmode.GetAuthModeHeader(body.Headers)
	desiredAuthID := body.Headers[authmode.XRelyAuthID]

	var finalError error

	for _, authenticator := range a.Authenticators {
		authMode := authenticator.Mode()
		if desiredAuthMode != "" && desiredAuthMode != string(authMode) {
			continue
		}

		// if the request specifies an explicit authenticator ID,
		// only authenticates the matched authenticator and responds
		if desiredAuthID != "" {
			if slices.Contains(authenticator.IDs(), desiredAuthID) {
				result, _, err := a.authenticateOne(ctx, body, authenticator, span, metrics)

				return result, err
			}

			continue
		}

		// A request with a rejected credential must not be downgraded to an anonymous user.
		if authMode == authmode.AuthModeNoAuth && finalError != nil && a.HasCredential(body) {
			logger.Debug("Skipped the noAuth fallback because the request has a credential")

			continue
		}

		result, isTokenNotFound, err := a.authenticateOne(
			ctx,
			body,
			authenticator,
			span,
			metrics,
		)
		if err == nil {
			logger.Debug(
				"Authenticated",
				slog.Any("session_variables", result.SessionVariables),
				slog.String("auth_mode", string(authMode)),
			)

			return result, nil
		}

		// Return the last error that the request token was found, yet invalid.
		if finalError == nil || !isTokenNotFound {
			finalError = err
		}

		logger.Debug(
			"Authentication failed",
			slog.String("error", err.Error()),
			slog.String("auth_mode", string(authMode)),
		)
	}

	if finalError == nil {
		finalError = httperror.NewUnauthorizedError()
	}

	return authmode.AuthenticatedOutput{}, finalError
}

// HasCredential checks if the request carries a credential, valid or not. It is either the Authorization header
// or a value at the token location of any authenticator.
func (a *FallbackAuthenticator) HasCredential(body *authmode.AuthenticateRequestData) bool {
	if authmode.HasTokenAtLocation(body, &authscheme.TokenLocation{
		In:   authscheme.InHeader,
		Name: "authorization",
	}) {
		return true
	}

	return slices.ContainsFunc(a.Authenticators, func(au authmode.RelyAuthenticator) bool {
		detector, ok := au.(authmode.CredentialDetector)

		return ok && detector.HasCredential(body)
	})
}

// IDs returns identities of this authenticator.
func (a *FallbackAuthenticator) IDs() []string {
	results := make([]string, 0, len(a.Authenticators))

	for _, au := range a.Authenticators {
		results = append(results, au.IDs()...)
	}

	return results
}

// Close terminates all underlying authenticator resources.
func (a *FallbackAuthenticator) Close() error {
	var errs []error

	for _, au := range a.Authenticators {
		err := au.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (a *FallbackAuthenticator) authenticateOne(
	ctx context.Context,
	body *authmode.AuthenticateRequestData,
	authenticator authmode.RelyAuthenticator,
	span trace.Span,
	metrics *authmetrics.RelyAuthMetrics,
) (authmode.AuthenticatedOutput, bool, error) {
	authMode := authenticator.Mode()
	authModeAttr := authmetrics.NewAuthModeAttribute(authMode)

	result, err := authenticator.Authenticate(ctx, body)
	if err == nil {
		authIDAttr := authmetrics.NewAuthIDAttribute(result.ID)

		metrics.AuthModeTotalRequests.Add(
			ctx,
			1,
			metric.WithAttributeSet(
				attribute.NewSet(
					append(
						slices.Clip(a.CustomAttributes),
						authmetrics.AuthStatusSuccessAttribute,
						authModeAttr,
						authIDAttr,
					)...),
			),
		)

		return result, false, nil
	}

	span.AddEvent("Authentication failed", trace.WithAttributes(
		attribute.String("error", err.Error()),
	))

	isTokenNotFound := errors.Is(err, authmode.ErrAuthTokenNotFound)

	if !isTokenNotFound {
		attrs := slices.Clone(a.CustomAttributes)
		attrs = append(
			attrs,
			authmetrics.AuthStatusFailedAttribute,
			authModeAttr,
		)

		if result.ID != "" {
			attrs = append(attrs, attribute.String("auth.id", result.ID))
		}

		metrics.AuthModeTotalRequests.Add(
			ctx,
			1,
			metric.WithAttributeSet(
				attribute.NewSet(attrs...),
			),
		)
	}

	return result, isTokenNotFound, err
}
