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
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/relychan/gohttpc"
	"github.com/relychan/goutils"
	"github.com/relychan/goutils/httpheader"
	"golang.org/x/sync/singleflight"
)

const (
	// The minimum duration between two fetches that are triggered by unverifiable tokens.
	// Without it, every forged token sends a request to the identity provider.
	jwksRefreshCooldown = 10 * time.Second
	// The maximum duration of a fetch that is triggered by an unverifiable token.
	jwksRefreshTimeout = 30 * time.Second
	// The singleflight key of fetches that are triggered by unverifiable tokens.
	// They must not share results with the reload process, which ignores the cooldown.
	jwksRefreshKey = "refresh"
)

type jsonWebKeySet struct {
	Keys                []jose.JSONWebKey
	SignatureAlgorithms []jose.SignatureAlgorithm
}

// JWKS represents a JSON key set secret.
type JWKS struct {
	url      string
	inflight singleflight.Group
	// A set of cached JSON Web keys.
	cachedKeys atomic.Pointer[jsonWebKeySet]
	// The time of the last attempt to fetch keys, successful or not.
	lastFetchedAt atomic.Pointer[time.Time]
	// The HTTP client is used to fetch JSON web keys
	httpClient *gohttpc.Client
}

var _ SignatureVerifier = (*JWKS)(nil)

// GetSignatureAlgorithms get signature algorithms of the keyset.
func (j *JWKS) GetSignatureAlgorithms() []jose.SignatureAlgorithm {
	cachedKeys := j.cachedKeys.Load()
	if cachedKeys == nil {
		return []jose.SignatureAlgorithm{}
	}

	return cachedKeys.SignatureAlgorithms
}

// Equal checks if the target value is equal.
func (j *JWKS) Equal(target SignatureVerifier) bool {
	t, ok := target.(*JWKS)
	if !ok || t == nil {
		return false
	}

	return j.url == t.url
}

// VerifySignature verifies a JWT signature using cached and dynamically fetched JSON Web Keys (JWKS).
func (j *JWKS) VerifySignature(
	ctx context.Context,
	jws *jose.JSONWebSignature,
) ([]byte, error) {
	// We don't support JWTs signed with multiple signatures.
	keyID := ""

	for _, sig := range jws.Signatures {
		keyID = sig.Header.KeyID

		break
	}

	keyset := j.cachedKeys.Load()

	payload, ok := keyset.verify(jws, keyID)
	if ok {
		return payload, nil
	}

	// If the kid doesn't match, check for new keys from the remote. This is the
	// strategy recommended by the spec.
	//
	// https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys
	err := j.refreshKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch json web keys: %w", err)
	}

	latestKeyset := j.cachedKeys.Load()
	if latestKeyset == keyset {
		return nil, ErrJWTVerificationFailed
	}

	payload, ok = latestKeyset.verify(jws, keyID)
	if !ok {
		return nil, ErrJWTVerificationFailed
	}

	return payload, nil
}

// refreshKeys fetches the key set from the remote, unless it was fetched recently.
func (j *JWKS) refreshKeys(ctx context.Context) error {
	result := j.inflight.DoChan(jwksRefreshKey, func() (any, error) {
		lastFetchedAt := j.lastFetchedAt.Load()
		if lastFetchedAt != nil && time.Since(*lastFetchedAt) < jwksRefreshCooldown {
			return nil, nil
		}

		// The result is shared between requests.
		// The cancellation of the first request must not fail the others.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksRefreshTimeout)
		defer cancel()

		return j.keysFromRemote(fetchCtx)
	})

	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-result:
		return res.Err
	}
}

// verify checks the signature against keys that match the key ID.
func (ks *jsonWebKeySet) verify(jws *jose.JSONWebSignature, keyID string) ([]byte, bool) {
	if ks == nil {
		return nil, false
	}

	for _, key := range ks.Keys {
		if keyID != "" && key.KeyID != keyID {
			continue
		}

		payload, err := jws.Verify(&key)
		if err == nil {
			return payload, true
		}
	}

	return nil, false
}

// keysFromRemoteInflight syncs the key set from the remote set, records the values in the
// cache, and returns the key set.
func (j *JWKS) keysFromRemoteInflight(ctx context.Context) ([]jose.JSONWebKey, error) {
	result, err, _ := j.inflight.Do(j.url, func() (any, error) {
		return j.keysFromRemote(ctx)
	})
	if err != nil {
		return nil, err
	}

	keys, ok := result.([]jose.JSONWebKey)
	if !ok {
		return []jose.JSONWebKey{}, nil
	}

	return keys, nil
}

func (j *JWKS) keysFromRemote(ctx context.Context) ([]jose.JSONWebKey, error) {
	j.lastFetchedAt.Store(new(time.Now()))

	// Sync keys from the remote source.
	keys, updateErr := j.updateKeys(ctx)

	// If the keys were fetched successfully, update the cached keys and algorithms.
	if updateErr == nil {
		cachedKeys := &jsonWebKeySet{
			Keys:                keys,
			SignatureAlgorithms: getSignatureAlgorithmsFromJWKS(keys),
		}

		j.cachedKeys.Store(cachedKeys)
	}

	return keys, updateErr
}

func (j *JWKS) updateKeys(ctx context.Context) ([]jose.JSONWebKey, error) {
	req := j.httpClient.R(http.MethodGet, j.url)

	resp, err := req.Execute(ctx) //nolint:bodyclose
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrGetJWKsFailed, err.Error())
	}

	if resp.Body == nil {
		return nil, fmt.Errorf("%w: response body has no content", ErrGetJWKsFailed)
	}

	var keySet jose.JSONWebKeySet

	err = json.NewDecoder(resp.Body).Decode(&keySet)

	goutils.CloseResponse(resp)

	if err != nil {
		ct := resp.Header[httpheader.ContentType]

		if len(ct) > 0 && goutils.HasStringPrefixFold(ct[0], httpheader.ContentTypeJSON) {
			return nil, fmt.Errorf(
				"got Content-Type = application/json, but could not unmarshal as JSON: %w",
				err,
			)
		}

		return nil, fmt.Errorf("jwk: failed to decode keys: %w", err)
	}

	return keySet.Keys, nil
}
