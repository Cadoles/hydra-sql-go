# Running against hydra-dev

[`compose.override.yaml`](compose.override.yaml) swaps the PHP `hydra-sql`
service in the [hydra-dev](https://forge.cadoles.com) stack for this Go app, so
you can drive a full browser login → consent → logout against a real Ory Hydra.

## Prerequisites

- The `hydra-dev` checkout, with `hydra-sql-go` cloned adjacent to it.
- `sql.hydra.test`, `oidc.hydra.test`, etc. resolvable to `127.0.0.1` (the
  hydra-dev stack documents the required `/etc/hosts` entries).

## Point Hydra at this app's routes

This app uses `/login` and `/consent` (not the PHP app's `/`). Set Hydra's
login/consent UI URLs accordingly (in the hydra-dev Hydra config):

```yaml
urls:
  login:   http://sql.hydra.test/login
  consent: http://sql.hydra.test/consent
```

The original app relied on a `/` → `/login` redirect; this app drops it, so the
URLs must target `/login` and `/consent` directly.

> The hydra-dispatcher exposes the v1-style `/oauth2/auth/requests/...` admin
> paths (no `/admin` prefix). Set `HYDRA_API_PATH_PREFIX=""` so the app's client
> targets those paths instead of the Ory v2 `/admin/...` ones.

## Run

```bash
# from the hydra-dev checkout
docker compose \
  -f compose.main.yaml -f compose.oidc.yaml -f compose.sql.yaml \
  -f ../hydra-sql-go/examples/hydra-dev/compose.override.yaml \
  up --build
```

Start a login from the OIDC test client and sign in (password `123456`):

| Login | Hash |
| --- | --- |
| `test1@test.com` | bcrypt |
| `test2@test.com` | sha256 |
| `test3@test.com` | ssha |

After consent, inspect the issued `id_token` — it should carry the configured
`DATA_TO_FETCH` claims (email, lastname, firstname), proving the attributes
round-tripped login → consent through Hydra's `context` field.

## Automated SQL integration test

A database-backed test (no full stack needed) covers the real repository +
verifier + rehash:

```bash
docker run -d --name pg -e POSTGRES_PASSWORD=test -e POSTGRES_USER=test \
  -e POSTGRES_DB=testdb -p 15432:5432 postgres:16-alpine
TEST_DATABASE_DSN="postgres://test:test@127.0.0.1:15432/testdb?sslmode=disable" \
  go test -tags integration ./internal/auth/
```
