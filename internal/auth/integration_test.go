//go:build integration

// Integration tests that exercise the real SQL repository, password verifier,
// and authenticator against a live database. Run with:
//
//	TEST_DATABASE_DSN=postgres://user:pass@host:5432/db go test -tags integration ./internal/auth/
//
// Skipped automatically when TEST_DATABASE_DSN is unset.
package auth_test

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/auth/verifier"
	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
)

const testPW = "123456"

func makeSSHA(pw, salt string) string {
	sum := sha1.Sum(append([]byte(pw), []byte(salt)...))
	return "{SSHA}" + base64.StdEncoding.EncodeToString(append(sum[:], []byte(salt)...))
}

func setupDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	_, err = db.Exec(`DROP TABLE IF EXISTS usager;
		CREATE TABLE usager (email TEXT PRIMARY KEY, password TEXT, salt TEXT, lastname TEXT, firstname TEXT);`)
	if err != nil {
		t.Fatalf("create table: %v", err)
	}

	bcryptHash, _ := bcrypt.GenerateFromPassword([]byte(testPW), bcrypt.MinCost)
	rows := []struct{ email, password, salt, last, first string }{
		{"test1@test.com", string(bcryptHash), "", "One", "Test"},                                                 // bcrypt
		{"test2@test.com", "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92", "", "Two", "Test"}, // sha256("123456")
		{"test3@test.com", makeSSHA(testPW, "seasalt"), "", "Three", "Test"},                                      // ssha
	}
	for _, r := range rows {
		var salt any
		if r.salt != "" {
			salt = r.salt
		}
		if _, err := db.Exec(`INSERT INTO usager (email,password,salt,lastname,firstname) VALUES ($1,$2,$3,$4,$5)`,
			r.email, r.password, salt, r.last, r.first); err != nil {
			t.Fatalf("insert %s: %v", r.email, err)
		}
	}
	return db
}

func schema() config.SQLLoginConfig {
	return config.SQLLoginConfig{
		LoginColumnName: "email", PasswordColumnName: "password", SaltColumnName: "salt",
		TableName: "usager", DataToFetch: []string{"email", "lastname", "firstname"},
	}
}

func TestIntegrationAuthenticateAllHashTypes(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set")
	}
	db := setupDB(t, dsn)
	defer db.Close()

	repo, err := auth.NewSQLRepository(dsn, "", "", schema())
	if err != nil {
		t.Fatalf("repo: %v", err)
	}
	defer repo.Close()
	reg, err := verifier.NewRegistry([]string{"ssha", "bcrypt", "sha256"}, "", "")
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	a := auth.NewAuthenticator(repo, reg)
	ctx := context.Background()

	for _, login := range []string{"test1@test.com", "test2@test.com", "test3@test.com"} {
		u, err := a.Authenticate(ctx, login, testPW)
		if err != nil {
			t.Errorf("%s: expected success, got %v", login, err)
			continue
		}
		if u.Attributes["firstname"] != "Test" || u.Attributes["email"] != login {
			t.Errorf("%s: attributes = %v", login, u.Attributes)
		}
	}

	if _, err := a.Authenticate(ctx, "test1@test.com", "wrong"); err == nil {
		t.Error("wrong password must fail")
	}
	if _, err := a.Authenticate(ctx, "ghost@test.com", testPW); err == nil {
		t.Error("unknown user must fail")
	}
}

func TestIntegrationRehashUpgradesToBcrypt(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set")
	}
	db := setupDB(t, dsn)
	defer db.Close()

	repo, err := auth.NewSQLRepository(dsn, "", "", schema())
	if err != nil {
		t.Fatalf("repo: %v", err)
	}
	defer repo.Close()
	reg, _ := verifier.NewRegistry([]string{"ssha", "bcrypt", "sha256"}, "", "")
	a := auth.NewAuthenticator(repo, reg).WithRehash(true)
	ctx := context.Background()

	// test2 is sha256 → after a successful login it must be upgraded to bcrypt.
	if _, err := a.Authenticate(ctx, "test2@test.com", testPW); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	var stored string
	if err := db.QueryRow(`SELECT password FROM usager WHERE email='test2@test.com'`).Scan(&stored); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(stored) < 4 || stored[:2] != "$2" {
		t.Errorf("password not upgraded to bcrypt: %q", stored)
	}
	// And the upgraded user still authenticates.
	if _, err := a.Authenticate(ctx, "test2@test.com", testPW); err != nil {
		t.Errorf("re-auth after rehash failed: %v", err)
	}
}
