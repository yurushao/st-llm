package store

import (
	"errors"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
)

// dialect captures the few SQL differences between the supported databases.
type dialect uint8

const (
	dialectSQLite dialect = iota + 1
	dialectPostgres
	dialectMySQL
)

func (d dialect) String() string {
	switch d {
	case dialectSQLite:
		return "sqlite"
	case dialectPostgres:
		return "postgres"
	case dialectMySQL:
		return "mysql"
	}
	return "unknown"
}

// rebind converts "?" placeholders to "$n" for PostgreSQL. Queries in this package never
// contain a literal question mark, so a plain scan is sufficient.
func (d dialect) rebind(q string) string {
	if d != dialectPostgres || strings.IndexByte(q, '?') < 0 {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 16)
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

// ddl expands the type macros used by the migration statements.
//
//	{{str}}   short, indexable string
//	{{text}}  unbounded text
//	{{topt}}  table options
//	{{ine}}   "IF NOT EXISTS" for CREATE INDEX where supported
func (d dialect) ddl(s string) string {
	str, text, topt, ine := "TEXT", "TEXT", "", "IF NOT EXISTS"
	if d == dialectMySQL {
		// utf8mb4_bin gives the same case-sensitive key semantics as SQLite/PostgreSQL.
		str, text, ine = "VARCHAR(255)", "LONGTEXT", ""
		topt = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
	}
	return strings.NewReplacer("{{str}}", str, "{{text}}", text, "{{topt}}", topt, "{{ine}}", ine).Replace(s)
}

// onConflictIgnore returns the trailing clause that turns an INSERT into "insert, skip duplicates".
// The affected-row count then equals the number of rows actually inserted on all dialects.
func (d dialect) onConflictIgnore(pk string) string {
	if d == dialectMySQL {
		// A no-op update keeps real errors (truncation etc.) fatal, unlike INSERT IGNORE.
		// For a composite key ("a, b") the first column is enough for the no-op.
		col, _, _ := strings.Cut(pk, ",")
		col = strings.TrimSpace(col)
		return " ON DUPLICATE KEY UPDATE " + col + " = " + col
	}
	return " ON CONFLICT (" + pk + ") DO NOTHING"
}

// upsert returns the trailing clause that overwrites cols on a primary-key conflict.
func (d dialect) upsert(pk string, cols ...string) string {
	var b strings.Builder
	if d == dialectMySQL {
		b.WriteString(" ON DUPLICATE KEY UPDATE ")
		for i, c := range cols {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(c + " = VALUES(" + c + ")")
		}
		return b.String()
	}
	b.WriteString(" ON CONFLICT (" + pk + ") DO UPDATE SET ")
	for i, c := range cols {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(c + " = excluded." + c)
	}
	return b.String()
}

// upsertAdd returns the trailing clause that, on a primary-key conflict, adds the inserted value to the
// stored one for every column in add and overwrites the columns in set.
func (d dialect) upsertAdd(table, pk string, add, set []string) string {
	var b strings.Builder
	if d == dialectMySQL {
		b.WriteString(" ON DUPLICATE KEY UPDATE ")
		for i, c := range add {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(c + " = " + c + " + VALUES(" + c + ")")
		}
		for _, c := range set {
			b.WriteString(", " + c + " = VALUES(" + c + ")")
		}
		return b.String()
	}
	b.WriteString(" ON CONFLICT (" + pk + ") DO UPDATE SET ")
	for i, c := range add {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(c + " = " + table + "." + c + " + excluded." + c)
	}
	for _, c := range set {
		b.WriteString(", " + c + " = excluded." + c)
	}
	return b.String()
}

// values builds "(?,?,..),(?,?,..)" (or the $n form) for a multi-row insert.
func (d dialect) values(rows, cols int) string {
	var b strings.Builder
	b.Grow(rows * (cols*4 + 3))
	n := 0
	for r := 0; r < rows; r++ {
		if r > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('(')
		for c := 0; c < cols; c++ {
			if c > 0 {
				b.WriteByte(',')
			}
			if d == dialectPostgres {
				n++
				b.WriteByte('$')
				b.WriteString(strconv.Itoa(n))
			} else {
				b.WriteByte('?')
			}
		}
		b.WriteByte(')')
	}
	return b.String()
}

// isDuplicate reports a primary-key / unique violation.
func (d dialect) isDuplicate(err error) bool {
	switch d {
	case dialectSQLite:
		var e *sqlite.Error
		if errors.As(err, &e) {
			c := e.Code()
			return c == 1555 || c == 2067 // SQLITE_CONSTRAINT_PRIMARYKEY / _UNIQUE
		}
	case dialectPostgres:
		var e *pgconn.PgError
		return errors.As(err, &e) && e.Code == "23505"
	case dialectMySQL:
		var e *mysql.MySQLError
		return errors.As(err, &e) && e.Number == 1062
	}
	return false
}

// isRetryable reports transient transaction failures (deadlock, serialization, lock timeout).
func (d dialect) isRetryable(err error) bool {
	switch d {
	case dialectSQLite:
		var e *sqlite.Error
		if errors.As(err, &e) {
			c := e.Code() & 0xff
			return c == 5 || c == 6 // SQLITE_BUSY / SQLITE_LOCKED
		}
	case dialectPostgres:
		var e *pgconn.PgError
		return errors.As(err, &e) && (e.Code == "40001" || e.Code == "40P01")
	case dialectMySQL:
		var e *mysql.MySQLError
		return errors.As(err, &e) && (e.Number == 1213 || e.Number == 1205)
	}
	return false
}

// isAlreadyExists reports "object already exists" DDL errors. Only MySQL needs this because
// it has no CREATE INDEX IF NOT EXISTS and its DDL is not transactional.
func (d dialect) isAlreadyExists(err error) bool {
	if d != dialectMySQL {
		return false
	}
	var e *mysql.MySQLError
	return errors.As(err, &e) && (e.Number == 1061 || e.Number == 1050 || e.Number == 1060) // dup index / table / column
}
