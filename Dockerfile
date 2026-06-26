# syntax=docker/dockerfile:1

# --- build stage ---
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hydra-sql ./cmd/hydra-sql

# --- runtime stage ---
FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 app
WORKDIR /app

COPY --from=build /out/hydra-sql /app/hydra-sql

# Default assets are shipped on disk so a downstream image can override
# individual files (templates / style / translations) via COPY. The overlay
# filesystem prefers the on-disk copy and falls back to the embedded default.
COPY internal/assets/defaults/templates/   /app/web/templates/
COPY internal/assets/defaults/static/       /app/web/static/
COPY internal/assets/defaults/translations/ /app/translations/

ENV TEMPLATES_DIR=/app/web/templates \
    STATIC_DIR=/app/web/static \
    TRANSLATIONS_DIR=/app/translations \
    LISTEN_ADDR=:8080

EXPOSE 8080
USER app
ENTRYPOINT ["/app/hydra-sql"]
