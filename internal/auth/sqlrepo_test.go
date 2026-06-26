package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
)

func TestBuildQuery(t *testing.T) {
	cases := []struct {
		name      string
		schema    config.SQLLoginConfig
		ph        string
		wantQuery string
		wantData  []string
		wantSalt  int
	}{
		{
			name: "with salt, postgres",
			schema: config.SQLLoginConfig{
				LoginColumnName: "email", PasswordColumnName: "password",
				SaltColumnName: "salt", TableName: "usager",
				DataToFetch: []string{"email", "lastname", "firstname"},
			},
			ph:        "$1",
			wantQuery: "SELECT password,salt,email,lastname,firstname FROM usager WHERE email = $1",
			wantData:  []string{"email", "lastname", "firstname"},
			wantSalt:  1,
		},
		{
			name: "no salt, mysql",
			schema: config.SQLLoginConfig{
				LoginColumnName: "login", PasswordColumnName: "pwd",
				TableName: "users", DataToFetch: []string{"login"},
			},
			ph:        "?",
			wantQuery: "SELECT pwd,login FROM users WHERE login = ?",
			wantData:  []string{"login"},
			wantSalt:  -1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			salt := -1
			q, data := buildQuery(tc.schema, tc.ph, &salt)
			if q != tc.wantQuery {
				t.Errorf("query = %q\nwant   %q", q, tc.wantQuery)
			}
			if salt != tc.wantSalt {
				t.Errorf("saltIndex = %d, want %d", salt, tc.wantSalt)
			}
			if len(data) != len(tc.wantData) {
				t.Errorf("data cols = %v, want %v", data, tc.wantData)
			}
		})
	}
}

func TestResolveDSN(t *testing.T) {
	cases := []struct {
		dsn, user, pass string
		wantDriver      string
		wantPlaceholder string
		wantErr         bool
	}{
		{dsn: "postgres://u:p@host:5432/db", wantDriver: "pgx", wantPlaceholder: "$1"},
		{dsn: "postgresql://host:5432/db", user: "lasql", pass: "lasql", wantDriver: "pgx", wantPlaceholder: "$1"},
		{dsn: "mysql://u:p@host:3306/db", wantDriver: "mysql", wantPlaceholder: "?"},
		{dsn: "oracle://x/y", wantErr: true},
	}
	for _, tc := range cases {
		driver, goDSN, ph, err := resolveDSN(tc.dsn, tc.user, tc.pass)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected error", tc.dsn)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.dsn, err)
			continue
		}
		if driver != tc.wantDriver || ph != tc.wantPlaceholder {
			t.Errorf("%q: driver=%q ph=%q", tc.dsn, driver, ph)
		}
		if tc.user != "" && goDSN == "" {
			t.Errorf("%q: empty goDSN", tc.dsn)
		}
	}
}

func newMockRepo(t *testing.T, schema config.SQLLoginConfig) (*SQLRepository, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	r := &SQLRepository{db: db, schema: schema, saltIndex: -1}
	r.query, r.dataColumns = buildQuery(schema, "$1", &r.saltIndex)
	return r, mock
}

func TestFetchByLogin(t *testing.T) {
	schema := config.SQLLoginConfig{
		LoginColumnName: "email", PasswordColumnName: "password",
		SaltColumnName: "salt", TableName: "usager",
		DataToFetch: []string{"email", "lastname", "firstname"},
	}
	r, mock := newMockRepo(t, schema)

	mock.ExpectQuery("SELECT password,salt,email,lastname,firstname FROM usager").
		WithArgs("a@b.c").
		WillReturnRows(sqlmock.NewRows([]string{"password", "salt", "email", "lastname", "firstname"}).
			AddRow("HASH", "SALT", "a@b.c", "Doe", "Jane"))

	creds, err := r.FetchByLogin(context.Background(), "a@b.c")
	if err != nil {
		t.Fatalf("FetchByLogin: %v", err)
	}
	if creds.HashedPassword != "HASH" {
		t.Errorf("hash = %q", creds.HashedPassword)
	}
	if !creds.HasSalt || creds.Salt != "SALT" {
		t.Errorf("salt = %q (has=%v)", creds.Salt, creds.HasSalt)
	}
	if creds.Attributes["firstname"] != "Jane" || creds.Attributes["email"] != "a@b.c" {
		t.Errorf("attributes = %v", creds.Attributes)
	}
	if _, ok := creds.Attributes["password"]; ok {
		t.Error("password leaked into attributes")
	}
}

func TestFetchByLoginNotFound(t *testing.T) {
	schema := config.SQLLoginConfig{
		LoginColumnName: "email", PasswordColumnName: "password",
		TableName: "usager", DataToFetch: []string{"email"},
	}
	r, mock := newMockRepo(t, schema)
	mock.ExpectQuery("SELECT").WithArgs("missing").WillReturnRows(sqlmock.NewRows([]string{"password", "email"}))

	_, err := r.FetchByLogin(context.Background(), "missing")
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("err = %v, want ErrUserNotFound", err)
	}
}
