# AGENTS.md

Instructions for coding agents working in this repository.

RelyAuth is an authentication webhook service written in Go. Hasura GraphQL Engine (v2) and Hasura DDN call it to verify request credentials, and it responds with session variables. It is security-sensitive: when in doubt, reject the request.

## Commands

| Task | Command |
| --- | --- |
| Build | `go build ./...` |
| Test without Docker | `go test -race ./...` |
| Test one package | `go test -race ./auth/jwt -run TestName` |
| Full test suite with Hasura (needs Docker) | `make test` |
| Format | `make format` |
| Vet | `go vet ./...` |
| Lint | `make lint` (`make lint-fix` to apply fixes) |
| Regenerate the JSON schema | `make build-jsonschema` |

Before finishing a change, run format, vet, lint and `go test -race ./...`. CI runs the same checks, plus the full suite.

- The end-to-end tests pass without running anything when `DDN_SERVER_URL` and `HASURA_SERVER_URL` are unset. Only `make test` covers the Hasura integration.
- The `jsonschema` test downloads schemas from GitHub, so it needs network access. It also rewrites `jsonschema/auth.schema.json`. Check `git status` after running it.

## Layout

| Path | Contents |
| --- | --- |
| `server/` | Entry point (`package main`), router setup |
| `handler/` | HTTP handlers for `/auth/ddn` and `/auth/hasura` |
| `config/` | Server config and auth manager initialization |
| `auth/` | Auth config parsing, `RelyAuthManager`, `FallbackAuthenticator` |
| `auth/authmode/` | Shared interfaces, types, security rules and errors |
| `auth/{apikey,jwt,webhook,noauth}/` | One package per auth mode |
| `auth/authmetrics/` | OpenTelemetry metrics and attributes |
| `authtests/` | Shared test suites, called from `server/main_test.go` |
| `jsonschema/` | Schema generator and its output, `auth.schema.json` |
| `examples/hasura/` | Docker Compose stack used by `make test` |

Configuration is loaded from:

- `RELY_AUTH_CONFIG_PATH`: auth config, default `/etc/rely-auth/auth.yaml`.
- `RELY_AUTH_SERVER_CONFIG_PATH`: optional server and telemetry config. Environment variables override its values.

## Behavior to preserve

- Auth modes are tried in the order of `enumAuthModes` in `auth/authmode/enum.go`: API key, JWT, webhook, then noAuth. The order in the config file only matters within a mode.
- **A request with a rejected credential must not fall back to noAuth.** `FallbackAuthenticator` enforces this through `HasCredential`. Do not weaken it.
- All JWT configs share a single `JWTAuthenticator`.
- The context passed to `NewRelyAuthManager` also drives background JWKS reloading. Do not pass one that is canceled when initialization returns.
- Handlers respond with 401 when authentication fails or `x-hasura-role` is empty. Do not expose the reason to the client; record it in the span or logs.
- Header names in `AuthenticateRequestData` are lowercase by the time they reach an authenticator.
- `RelyAuthenticatorOptions.CustomAttributes` is shared between requests. Use `slices.Clip` before appending to it.

## Adding an auth mode

1. Add the constant to `auth/authmode/enum.go`, and place it in `enumAuthModes` by cost.
2. Create `auth/<mode>/` with a config implementing `RelyAuthModeInterface` and an authenticator implementing `RelyAuthenticator`.
3. Implement `CredentialDetector` if the mode reads a credential from the request.
4. Register the config in both `UnmarshalJSON` and `UnmarshalYAML` in `auth/config.go`.
5. Add a case to `RelyAuthManager.init` in `auth/manager.go`. Unknown types are skipped there without an error.
6. Add the package and config types to `jsonschema/generate.go`, then run `make build-jsonschema`.
7. Add unit tests and extend `authtests/`.

Run `make build-jsonschema` after changing any config struct or its doc comments, since the comments become schema descriptions.

## Security

- Pin the expected JWT signing algorithms. Never trust the token's `alg` header on its own.
- Verify the signature before trusting any claim, then validate `exp`, `nbf`, `iss` and `aud`. Keep clock skew at 60 seconds or less.
- Load keys only from configured sources. Never use keys from the token's `jwk` or `jku` headers.
- Do not log tokens, keys or other secrets.
- Use the standard library or `go-jose/v4` for cryptography. Do not implement your own.

## Code conventions

Follow idiomatic Go. `.golangci.yml` enables nearly all linters and is the authority on style. In addition:

- Start each new Go file with the license header used by the existing files.
- Return early and keep the happy path left-aligned.
- Wrap errors with context using `%w`. Use sentinel errors for common validation failures. Do not both log and return an error.
- Validate configuration, including regular expressions, in `Validate()` or at startup, not per request.
- Use pointers for optional config fields, so that "not set" differs from the zero value.
- Accept `context.Context` as the first parameter of any function that performs I/O.
- Make sure every goroutine has a way to stop.
- Document exported symbols. Comments explain why, are written in English and contain no emoji.
- Prefer the standard library, and keep dependencies minimal.

Use the project's established libraries:

- Routing: `github.com/go-chi/chi/v5`, not `http.ServeMux`.
- YAML: `github.com/pb33f/go-yaml`.
- Environment-backed config values: `github.com/hasura/goenvconf`.
- HTTP clients: `github.com/relychan/gohttpc`. Close response bodies with `goutils.CloseResponse(resp)` from `github.com/relychan/goutils`, and do not store per-request state on a client.
- Content types: read `resp.Header[httpheader.ContentType]` and check it with `httpheader.IsContentTypeJSON` from `github.com/relychan/goutils/httpheader`.

## Tests

- Put tests next to the code, in the same package, unless testing only the public API.
- Use table-driven tests with descriptive `snake_case` subtest names.
- Cover error paths and edge cases as well as success. Check messages with `assert.ErrorContains`.
- Use `t.Helper()`, `t.Cleanup()`, `t.Setenv()` and `t.TempDir()` where they apply.
- Changes to authentication logic need tests for rejected credentials, not only accepted ones.

## Git and releases

- Branch from `main`. Do not commit or push unless asked.
- Use conventional commit prefixes, such as `fix:`, `chore:` or `ci:`.
- Pushing a `v*` tag builds and publishes the Docker images. Do not create tags unless asked.
- The Dockerfile sets the version with `-X main.BuildVersion`. The linker ignores a wrong symbol path without an error.
