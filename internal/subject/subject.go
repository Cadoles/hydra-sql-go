// Package subject computes the OIDC subject sent to Hydra. By default the
// subject is the user's login; if a subject_rewrite_expression is configured it
// is evaluated (expr-lang) against the user's attributes.
//
// Note vs the original Symfony app: Symfony ExpressionLanguage used "~" for
// string concatenation; expr-lang uses "+". Existing expressions must be
// migrated accordingly (e.g. firstname~"."~lastname → firstname + "." + lastname).
package subject

import (
	"fmt"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
)

// Builder turns a user's login + attributes into an OIDC subject.
type Builder struct {
	program *vm.Program // nil when no expression is configured
}

// New compiles the optional rewrite expression. An empty expression yields a
// builder that returns the login unchanged.
func New(expression string) (*Builder, error) {
	if expression == "" {
		return &Builder{}, nil
	}
	prog, err := expr.Compile(expression,
		expr.Env(map[string]string{}),
		expr.AllowUndefinedVariables(),
	)
	if err != nil {
		return nil, fmt.Errorf("compile subject_rewrite_expression: %w", err)
	}
	return &Builder{program: prog}, nil
}

// Build returns the subject for the given login and attributes.
func (b *Builder) Build(login string, attrs map[string]string) (string, error) {
	if b.program == nil {
		return login, nil
	}
	out, err := expr.Run(b.program, attrs)
	if err != nil {
		return "", fmt.Errorf("evaluate subject_rewrite_expression: %w", err)
	}
	return fmt.Sprint(out), nil
}
