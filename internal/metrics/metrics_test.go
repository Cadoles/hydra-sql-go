package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestLoginOutcomeCounts(t *testing.T) {
	m := New(prometheus.NewRegistry())
	m.LoginOutcome(LoginSuccess)
	m.LoginOutcome(LoginSuccess)
	m.LoginOutcome(LoginInvalid)

	if got := testutil.ToFloat64(m.logins.WithLabelValues(LoginSuccess)); got != 2 {
		t.Errorf("success = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.logins.WithLabelValues(LoginInvalid)); got != 1 {
		t.Errorf("invalid = %v, want 1", got)
	}
}

func TestMiddlewareRecordsRequestWithRoutePattern(t *testing.T) {
	m := New(prometheus.NewRegistry())
	r := chi.NewRouter()
	r.Use(m.Middleware)
	r.Get("/login", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	r.Handle("/metrics", m.Handler())

	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/login", nil))

	if got := testutil.ToFloat64(m.httpRequests.WithLabelValues("GET", "/login", "200")); got != 1 {
		t.Errorf("request count = %v, want 1", got)
	}

	// The /metrics endpoint exposes the series.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "http_requests_total") {
		t.Error("/metrics missing http_requests_total")
	}
}
