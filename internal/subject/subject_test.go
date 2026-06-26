package subject

import "testing"

func TestNoExpressionReturnsLogin(t *testing.T) {
	b, err := New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := b.Build("alice@example.com", map[string]string{"email": "alice@example.com"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got != "alice@example.com" {
		t.Errorf("got %q, want login", got)
	}
}

func TestExpressionConcatenation(t *testing.T) {
	b, err := New(`firstname + "." + lastname + "@example.com"`)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := b.Build("ignored", map[string]string{"firstname": "jane", "lastname": "doe"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got != "jane.doe@example.com" {
		t.Errorf("got %q", got)
	}
}

func TestInvalidExpressionFailsAtCompile(t *testing.T) {
	if _, err := New("firstname +"); err == nil {
		t.Fatal("expected compile error")
	}
}
