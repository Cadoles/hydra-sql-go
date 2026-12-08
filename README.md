# hydra-sql-go

A stateless [LoginApp](https://www.ory.sh/docs/hydra/concepts/login) for the
[Ory Hydra](https://github.com/ory/hydra) OAuth2/OIDC server. It authenticates a
user against a SQL database and drives Hydra's login → consent → logout flow.

Go reimplementation of the PHP/Symfony `hydra-sql` app.

## How it differs from the original

- **Stateless** — no server-side session. The `login_challenge` rides the URL,
  and user attributes travel login → consent through Hydra's `context` field.
- **Official SDK** — talks to Hydra via `github.com/ory/hydra-client-go/v26`.
- **Pinned hash algorithms** — password verification only consults the
  configured `ALLOWED_HASH_ALGOS` allowlist (the PHP app tried *every* algorithm).
- **Constant-time miss** — a dummy verify runs when the user does not exist, so
  timing does not leak account existence.
- **Single login handler** — authentication and login-accept happen in one POST;
  the original's `/` and `/connect/login-accept` redirects are gone.
- **Redis is optional** — used only as a rate-limit counter.

## Flow

```
Hydra → GET /login?login_challenge=…   show form (or accept if Hydra can skip)
POST /login                            authenticate → accept login (subject + context=attrs) → 303
Hydra → GET /consent?consent_challenge=…  forward context attrs into id_token → 303
Hydra → GET /logout?logout_challenge=…    accept logout → 303
GET /health
```

Point Hydra's `urls.login` at `…/login` and `urls.consent` at `…/consent`.

### Serving under a sub-path

To run behind a reverse proxy at a sub-path (e.g. `/auth/sql`), have the proxy
send `X-Forwarded-Prefix: /auth/sql` and strip the prefix before forwarding. The
app emits that prefix in every generated URL (form actions, static assets,
locale links). The header is sanitized (must be a single absolute path, safe
characters, not protocol-relative); it is not gated on `TRUSTED_PROXIES` because
it only affects the same-origin path of emitted links, and the proxy sets it
authoritatively.

`GET /metrics` exposes Prometheus metrics: `http_requests_total` /
`http_request_duration_seconds` (by method + route + status) and
`login_attempts_total` (by outcome: success, invalid_credentials,
technical_error, altcha_failed, rate_limited).

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `HYDRA_ADMIN_BASE_URL` | — | **required** — Hydra admin API (or the dispatcher) |
| `HYDRA_API_PATH_PREFIX` | `/admin` | SDK path prefix; set `""` for the Cadoles dispatcher (v1-style `/oauth2/...`) |
| `BASE_URL` | `http://localhost:8080` | this app's external URL (https → Secure cookies) |
| `DSN_REMOTE_DATABASE` | — | **required** — `postgres://…` or `mysql://…` |
| `DB_USER` / `DB_PASSWORD` | — | fill credentials when the DSN omits them |
| `SECURITY_PATTERN` | empty (password only) | order of `password,salt,pepper` |
| `PEPPER` | — | secret appended per the pattern |
| `ALLOWED_HASH_ALGOS` | `argon2id,ssha,bcrypt,sha256,sha512` | enabled verifiers; also accepts `argon2i`, `md5`, `sha1`, `sha224`, `sha384` |
| `REHASH_ON_LOGIN` | `false` | on success, upgrade legacy hashes to bcrypt (needs UPDATE on the password column; bcrypt and argon2 are left as-is) |
| `APP_LOCALES` | `fr,en` | available locales |
| `DEFAULT_LOCALE` | `fr` | |
| `REMEMBER_ME_ENABLED` | `true` | show the remember-me checkbox |
| `REMEMBER_ME_FORCE` | `false` | when the checkbox is disabled, the forced remember value |
| `REMEMBER_FOR` | `0` | seconds Hydra remembers the session (0 = Hydra default) |
| `CLAIM_SCOPES` | `email:email` (rest→profile) | `attr:scope` map; a claim is sent only if its scope was granted |
| `FILTER_CLAIMS_BY_SCOPE` | `true` | gate id_token claims by granted scope; `false` emits all attributes |
| `AUTH_AMR` | `pwd` | authentication methods references advertised on the id_token |
| `AUTH_ACR` | — | authentication context class reference (optional) |
| `CONSENT_AUTO_ACCEPT` | `true` | grant requested scopes without a consent page; set `false` to show one |
| `CONSENT_REMEMBER` | `true` | let Hydra cache consent so subsequent authorizes skip it |
| `CONSENT_REMEMBER_FOR` | `0` | seconds to remember consent (0 = Hydra default) |
| `APP_SECRET` | — | **required** — signs CSRF + locale cookies |
| `TEMPLATES_DIR` / `STATIC_DIR` / `TRANSLATIONS_DIR` | `/app/web/...`, `/app/translations` | override dirs |
| `ALTCHA_ENABLED` | `true` | captcha on the login form |
| `ALTCHA_HOST` | — | required when enabled — Altcha server origin |
| `ALTCHA_BASE_URL` | — | optional path prefix |
| `ALTCHA_WIDGET_SCRIPT` | jsDelivr CDN | widget JS module URL |
| `RATE_LIMIT_MAX` | `3` | failed login attempts per IP+login; `0` disables |
| `RATE_LIMIT_WINDOW` | `15m` | window after which the counter resets |
| `REDIS_DSN` | — | optional; rate-limit counter shared across replicas |
| `TRUSTED_PROXIES` | — | CIDRs/IPs whose `X-Forwarded-For` is trusted for client IP |
| `LISTEN_ADDR` | `:8080` | |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` (sets the slog level) |

### Logging

All logs are structured JSON (slog) on stdout, filtered by `LOG_LEVEL`:

| Level | What is logged |
| --- | --- |
| `error` | 5xx responses, infrastructure failures (DB scan error, Hydra API failure, technical auth error, render failure) |
| `warn` | 4xx responses, rejected logins (invalid credentials, captcha fail, rate-limited), bad/missing challenges, invalid CSRF, rehash failures, user-not-found |
| `info` | one line per auth-flow request (login/consent/logout), login attempts and outcomes (success/skip/deny), consent decisions, auto-accepted consent, password rehashed. Health, `/metrics` and static assets are NOT logged at info |
| `debug` | every HTTP request including health/metrics/static, SQL queries (op + login, no password), Hydra admin API calls (op + challenge), skip/consent entry. No passwords are ever logged |

> Passwords are never logged at any level. Login values ARE logged (needed for correlating failed attempts); redact by running through a log scrubber if your policy forbids user identifiers in logs.

### Database schema

These env vars map the query to your table (defaults match the example dataset):

| Variable | Default | Notes |
| --- | --- | --- |
| `LOGIN_COLUMN_NAME` | `email` | |
| `PASSWORD_COLUMN_NAME` | `password` | |
| `SALT_COLUMN_NAME` | `salt` | empty = no salt column |
| `TABLE_NAME` | `usager` | |
| `DATA_TO_FETCH` | `email,lastname,firstname` | comma list → id_token claims |

> The OIDC subject is always the user's login. Subject namespacing/rewriting is
> deliberately left to the deployment (e.g. a hydra-dispatcher login-accept
> webhook): rewriting it here would break the stateless re-fetch of attributes by
> subject at consent.

## Build & run

```bash
go build ./... && go test ./...
docker build -t hydra-sql-go .
```

## Extending the image (templates / styles / translations)

Default assets ship on disk; the overlay filesystem serves any file you place at
the same path and falls back to the embedded default for the rest. Override just
what you need:

```dockerfile
FROM ghcr.io/cadoles/hydra-sql-go:latest
COPY my-style.css      /app/web/static/style.css
COPY login.html.tmpl   /app/web/templates/login.html.tmpl
COPY messages.fr.json  /app/translations/messages.fr.json
```

A working example lives in [`examples/custom-theme`](examples/custom-theme).

## Testing

```bash
go test ./...                                  # unit tests
go test -tags integration ./internal/auth/     # DB-backed (needs TEST_DATABASE_DSN)
```

To exercise the full login → consent → logout flow against a real Ory Hydra,
see [`examples/hydra-dev`](examples/hydra-dev) for a compose override that plugs
this app into the hydra-dev stack.

## CI / Release (GitHub Actions)

- **Test** (`.github/workflows/test.yaml`) — on pushes to `main` and on pull
  requests: `go mod tidy -diff`, `go mod verify`, build, `go fmt`, `go vet`,
  staticcheck, govulncheck, `go test -race`, the integration tests against
  PostgreSQL, then the image built and scanned by Trivy (fails on a
  vulnerability with a fix, MEDIUM and above).
- **Release** (`.github/workflows/release.yaml`) — triggered by pushing a semver
  tag (`vX.Y.Z`). Builds and pushes `ghcr.io/cadoles/hydra-sql-go` (tags
  `X.Y.Z`, `X.Y`, `latest`), attests its CycloneDX SBOM, signs both with
  cosign, and creates a GitHub release with a changelog and the SBOM.

  ```bash
  git tag v1.2.3 && git push origin v1.2.3
  ```

  Required repository secrets:

  | Secret | Use |
  | --- | --- |
  | `COSIGN_PRIVATE_KEY` / `COSIGN_PASSWORD` | the private key matching [`cosign.pub`](cosign.pub) and its password |

  The image is pushed and the release created with the workflow's own token.

Go modules, actions and images are pinned (by digest for the last two) and
bumped by Renovate ([`renovate.json`](renovate.json)).

Releases up to 1.1.3 went to `reg.cadoles.com/cadoles/hydra-sql-go`, unsigned.

### Verifying an image

The key pair is that of
[hydra-dispatcher-go](https://github.com/Cadoles/hydra-dispatcher-go). Verify a
digest, the one the release notes give, never a tag:

```bash
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/cadoles/hydra-sql-go@sha256:<digest>
cosign verify-attestation --key cosign.pub --insecure-ignore-tlog=true \
  --type cyclonedx ghcr.io/cadoles/hydra-sql-go@sha256:<digest>
```

The signatures are not recorded in a transparency log, hence
`--insecure-ignore-tlog`: the key is what proves.

## License

GNU Affero General Public License version 3 or later
(`AGPL-3.0-or-later`): see [LICENSE](LICENSE).
