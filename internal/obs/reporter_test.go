package obs

import "testing"

func TestInitNoDSNReturnsNoop(t *testing.T) {
	r, flush, err := Init("", "", "")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, ok := r.(Noop); !ok {
		t.Errorf("expected Noop reporter, got %T", r)
	}
	r.Capture(nil) // must not panic
	flush()        // must not panic
}
