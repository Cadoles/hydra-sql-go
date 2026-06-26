package captcha

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func encodeSolution(t *testing.T, m map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(m)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestAltchaVerify(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/verify":
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			_ = json.NewEncoder(w).Encode(map[string]bool{"success": gotPayload["ok"] == true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := NewAltcha(srv.URL, "", 5*time.Second)

	if !a.Verify(context.Background(), encodeSolution(t, map[string]any{"ok": true})) {
		t.Error("expected success when server returns success:true")
	}
	if a.Verify(context.Background(), encodeSolution(t, map[string]any{"ok": false})) {
		t.Error("expected failure when server returns success:false")
	}
	if gotPayload["ok"] != false {
		t.Errorf("server did not receive the decoded payload: %v", gotPayload)
	}
}

func TestAltchaVerifyRejectsBadInput(t *testing.T) {
	a := NewAltcha("http://unused", "", time.Second)
	if a.Verify(context.Background(), "") {
		t.Error("empty solution must fail")
	}
	if a.Verify(context.Background(), "not-base64-%%%") {
		t.Error("invalid base64 must fail")
	}
	if a.Verify(context.Background(), base64.StdEncoding.EncodeToString([]byte("not json"))) {
		t.Error("invalid json must fail")
	}
}

func TestAltchaChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/request" {
			_, _ = w.Write([]byte(`{"challenge":"abc","salt":"s"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	a := NewAltcha(srv.URL, "", 5*time.Second)
	got, err := a.Challenge(context.Background())
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	if got != `{"challenge":"abc","salt":"s"}` {
		t.Errorf("challenge = %q", got)
	}
}

func TestNoopAcceptsAndIsNotChallenger(t *testing.T) {
	if !(Noop{}).Verify(context.Background(), "anything") {
		t.Error("Noop must accept")
	}
	if _, ok := any(Noop{}).(Challenger); ok {
		t.Error("Noop must not implement Challenger")
	}
}
