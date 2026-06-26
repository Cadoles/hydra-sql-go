package captcha

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// Challenger optionally provides a fresh challenge to embed in the form. The
// Noop verifier does not implement it; callers type-assert.
type Challenger interface {
	Challenge(ctx context.Context) (string, error)
}

// Altcha verifies solutions against an Altcha server: the client posts the
// base64-encoded solution payload to <host><baseURL>/verify and trusts it only
// when the server answers {"success": true}.
type Altcha struct {
	host    string
	baseURL string
	client  *http.Client
}

// NewAltcha builds an Altcha verifier. host is the server origin and baseURL an
// optional path prefix (both as configured for the original app).
func NewAltcha(host, baseURL string, timeout time.Duration) *Altcha {
	return &Altcha{host: host, baseURL: baseURL, client: &http.Client{Timeout: timeout}}
}

// Verify reports whether the encoded solution is accepted by the Altcha server.
func (a *Altcha) Verify(ctx context.Context, encodedSolution string) bool {
	if encodedSolution == "" {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(encodedSolution)
	if err != nil {
		return false
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return false
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.host+a.baseURL+"/verify", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var parsed struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return false
	}
	return parsed.Success
}

// Challenge fetches a fresh challenge JSON from <host><baseURL>/request to embed
// in the widget. Returns "" on failure (the widget can fall back to its own URL).
func (a *Altcha) Challenge(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.host+a.baseURL+"/request", nil)
	if err != nil {
		return "", err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", nil
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

var (
	_ Verifier   = (*Altcha)(nil)
	_ Challenger = (*Altcha)(nil)
)
