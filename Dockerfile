# --- build stage ---
# Images pinned by digest, bumped by Renovate. This one sets GOTOOLCHAIN=local:
# keep its Go version that of the toolchain directive of go.mod.
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hydra-sql ./cmd/hydra-sql

# --- runtime stage ---
# apk upgrade takes the fixes Alpine published since the base image: Trivy
# fails the CI on a vulnerability with a fix, and the base image lags behind.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates \
 && adduser -D -u 10001 app
WORKDIR /app

COPY --from=build /out/hydra-sql /app/hydra-sql

# Default assets are shipped on disk so a downstream image can override
# individual files (templates / style / translations) via COPY. The overlay
# filesystem prefers the on-disk copy and falls back to the embedded default.
COPY internal/assets/defaults/templates/   /app/web/templates/
COPY internal/assets/defaults/static/       /app/web/static/
COPY internal/assets/defaults/translations/ /app/translations/

# The version of the release (the tag), which the app reports to Sentry; a
# deployment may still set VERSION itself.
ARG VERSION=dev
ENV VERSION=${VERSION} \
    TEMPLATES_DIR=/app/web/templates \
    STATIC_DIR=/app/web/static \
    TRANSLATIONS_DIR=/app/translations \
    LISTEN_ADDR=:8080

EXPOSE 8080
USER app
ENTRYPOINT ["/app/hydra-sql"]
