package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver

	"forge.cadoles.com/vcarroy/hydra-sql-go/internal/config"
)

// SQLRepository fetches user credentials from the remote SQL database. The
// query is built once from the schema config; password/salt are read into
// nullable columns and the remaining configured columns become attributes.
type SQLRepository struct {
	db          *sql.DB
	schema      config.SQLLoginConfig
	query       string
	placeholder string   // SQL bind placeholder style ($1 or ?)
	dataColumns []string // attribute columns, in SELECT order after password/salt
	saltIndex   int      // position of salt in the scan, or -1
	logger      *slog.Logger
}

// NewSQLRepository opens the database described by the DSN and prepares the
// login query. Credentials may be embedded in the DSN URL or supplied via
// dbUser/dbPassword (the latter fill in only when the URL omits them).
func NewSQLRepository(dsn, dbUser, dbPassword string, schema config.SQLLoginConfig) (*SQLRepository, error) {
	driver, goDSN, placeholder, err := resolveDSN(dsn, dbUser, dbPassword)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(driver, goDSN)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", driver, err)
	}
	r := &SQLRepository{db: db, schema: schema, placeholder: placeholder, saltIndex: -1, logger: slog.Default()}
	r.query, r.dataColumns = buildQuery(schema, placeholder, &r.saltIndex)
	r.log().Debug("sql repository ready", "driver", driver, "table", schema.TableName)
	return r, nil
}

// WithLogger sets the logger used for SQL trace logs. Returns the receiver for
// chaining.
func (r *SQLRepository) WithLogger(l *slog.Logger) *SQLRepository {
	if l != nil {
		r.logger = l
	}
	return r
}

// log returns the configured logger or the default slog logger when none was
// set (e.g. when the repository is built directly in tests).
func (r *SQLRepository) log() *slog.Logger {
	if r.logger != nil {
		return r.logger
	}
	return slog.Default()
}

// Close releases the underlying connection pool.
func (r *SQLRepository) Close() error { return r.db.Close() }

// buildQuery assembles the SELECT. Column order is: password, [salt], then the
// data_to_fetch columns. saltIndex is set to the salt's scan position or -1.
func buildQuery(s config.SQLLoginConfig, placeholder string, saltIndex *int) (string, []string) {
	cols := []string{s.PasswordColumnName}
	if s.SaltColumnName != "" {
		*saltIndex = len(cols)
		cols = append(cols, s.SaltColumnName)
	}
	dataStart := len(cols)
	cols = append(cols, s.DataToFetch...)

	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s = %s",
		strings.Join(cols, ","), s.TableName, s.LoginColumnName, placeholder)
	return q, cols[dataStart:]
}

// FetchByLogin runs the prepared query and maps the row into Credentials.
func (r *SQLRepository) FetchByLogin(ctx context.Context, login string) (*Credentials, error) {
	r.log().Debug("sql query", "op", "fetch_by_login", "login", login)
	row := r.db.QueryRowContext(ctx, r.query, login)

	// One NullString per selected column, scanned positionally.
	ncols := 1 + len(r.dataColumns)
	if r.saltIndex >= 0 {
		ncols++
	}
	cells := make([]sql.NullString, ncols)
	dest := make([]any, ncols)
	for i := range cells {
		dest[i] = &cells[i]
	}

	switch err := row.Scan(dest...); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrUserNotFound
	case err != nil:
		r.log().Error("sql scan failed", "op", "fetch_by_login", "login", login, "err", err)
		return nil, fmt.Errorf("query user: %w", err)
	}

	creds := &Credentials{
		HashedPassword: cells[0].String,
		Attributes:     make(map[string]string, len(r.dataColumns)),
	}
	if r.saltIndex >= 0 {
		creds.Salt = cells[r.saltIndex].String
		creds.HasSalt = cells[r.saltIndex].Valid
	}
	dataStart := ncols - len(r.dataColumns)
	for i, name := range r.dataColumns {
		creds.Attributes[name] = cells[dataStart+i].String
	}
	return creds, nil
}

// UpdatePassword writes a new password hash for the login (opportunistic
// rehash). Requires the DB user to have UPDATE on the password column.
func (r *SQLRepository) UpdatePassword(ctx context.Context, login, hashedPassword string) error {
	placeholder1, placeholder2 := "$1", "$2"
	if r.placeholder == "?" {
		placeholder1, placeholder2 = "?", "?"
	}
	q := fmt.Sprintf("UPDATE %s SET %s = %s WHERE %s = %s",
		r.schema.TableName, r.schema.PasswordColumnName, placeholder1,
		r.schema.LoginColumnName, placeholder2)
	r.log().Debug("sql exec", "op", "update_password", "login", login)
	if _, err := r.db.ExecContext(ctx, q, hashedPassword, login); err != nil {
		r.log().Error("sql update password failed", "login", login, "err", err)
		return fmt.Errorf("update password: %w", err)
	}
	r.log().Info("password rehashed", "login", login)
	return nil
}

// resolveDSN maps a connection URL to a Go driver name, a driver-specific DSN,
// and the SQL placeholder style. Supports postgres(ql):// and mysql://.
func resolveDSN(dsn, dbUser, dbPassword string) (driver, goDSN, placeholder string, err error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", "", "", fmt.Errorf("parse DSN: %w", err)
	}
	// Fill credentials from the separate vars when the URL omits userinfo.
	if u.User == nil || u.User.Username() == "" {
		if dbUser != "" {
			u.User = url.UserPassword(dbUser, dbPassword)
		}
	}

	switch strings.ToLower(u.Scheme) {
	case "postgres", "postgresql":
		u.Scheme = "postgres"
		return "pgx", u.String(), "$1", nil
	case "mysql", "mariadb":
		c := mysql.NewConfig()
		c.Net = "tcp"
		c.Addr = u.Host
		c.DBName = strings.TrimPrefix(u.Path, "/")
		if u.User != nil {
			c.User = u.User.Username()
			c.Passwd, _ = u.User.Password()
		}
		return "mysql", c.FormatDSN(), "?", nil
	default:
		return "", "", "", fmt.Errorf("unsupported DSN scheme %q (want postgres:// or mysql://)", u.Scheme)
	}
}

var _ UserRepository = (*SQLRepository)(nil)
