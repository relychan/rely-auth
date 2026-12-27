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

package authmode

import (
	"errors"
	"fmt"
)

const (
	// XHasuraDefaultRole is the constant string of the x-hasura-default-role header name.
	XHasuraDefaultRole = "x-hasura-default-role"
	// XHasuraAllowedRoles is the constant string of the x-hasura-allowed-roles header name.
	XHasuraAllowedRoles = "x-hasura-allowed-roles"
	// XHasuraRole is the constant string of the x-hasura-role header name.
	XHasuraRole = "x-hasura-role"
	// XHasuraAuthMode is the constant string of the x-hasura-auth-mode header name.
	XHasuraAuthMode = "x-hasura-auth-mode"
	// XRelyAuthMode is the constant string of the x-rely-auth-mode header name.
	XRelyAuthMode = "x-rely-auth-mode"
	// XRelyAuthID is the constant string of the x-rely-auth-id header name.
	XRelyAuthID = "x-rely-auth-id"
)

var (
	// ErrAuthConfigRequired occurs when the auth config is null.
	ErrAuthConfigRequired = errors.New("auth definition is empty")
	// ErrAuthModeRequired occurs when the auth mode is null.
	ErrAuthModeRequired = errors.New("auth mode is empty")
	// ErrAuthConfigValueRequired occurs when the auth value is empty.
	ErrAuthConfigValueRequired = errors.New("auth definition value is empty")
	// ErrOnlyOneNoAuthModeAllowed occurs when there are many auth config definitions with noAuth mode.
	ErrOnlyOneNoAuthModeAllowed = errors.New("only one noAuth config is allowed")
	// ErrAuthFieldRequired occurs when a field in the auth config is empty.
	ErrAuthFieldRequired = errors.New("required field")
	// ErrAuthTokenNotFound occurs when the API key or token is not found.
	ErrAuthTokenNotFound = errors.New("auth token not found")
	// ErrUnsupportedAuthMode occurs when the auth mode is unsupported.
	ErrUnsupportedAuthMode = errors.New("unsupported auth mode")
	// ErrEmptyAllowedIPs occurs when the allowed IPs config is empty.
	ErrEmptyAllowedIPs = errors.New("allowed IPs config is empty")
	// ErrEmptyIncludeList occurs when an include list is configured but resolves to no value.
	ErrEmptyIncludeList = errors.New("include list is configured but has no value")
	// ErrInvalidSubnet occurs when the subnet string is invalid.
	ErrInvalidSubnet = errors.New("invalid IP or subnet")
	// ErrInvalidIP occurs when the IP string is invalid.
	ErrInvalidIP = errors.New("invalid IP")
	// ErrIPNotFound occurs when the IP does not exist in request headers.
	ErrIPNotFound = errors.New("ip not found")
	// ErrInvalidHeader occurs when the header does not satisfy the security rule.
	ErrInvalidHeader = errors.New("invalid header")
	// ErrInvalidClientIPLocation occurs when the client IP location enum is invalid.
	ErrInvalidClientIPLocation = fmt.Errorf(
		"invalid Client IP location. Expected one of %v",
		GetClientIPLocations(),
	)
	// ErrClientIPHeaderRequired occurs when headers are required if client IP is header.
	ErrClientIPHeaderRequired = errors.New(
		"require at least 1 header name if the client IP location is header")
)

// NewAuthFieldRequiredError creates a required auth field error.
func NewAuthFieldRequiredError(authMode AuthMode, name string) error {
	return fmt.Errorf("%w %s for %s auth mode", ErrAuthFieldRequired, name, authMode)
}
