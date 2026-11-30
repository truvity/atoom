package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Settings say how the driver reaches PostgreSQL. The host gives a connection string, explicit values, or both (an explicit value wins
// over the string). Nothing here names an installation: the host decides every value (record 0021).
type Settings struct {
	// DSN is a libpq connection string, keyword/value or URL. Empty reads the libpq environment variables (PGHOST, PGSSLMODE, ...), with
	// pgx's defaults for what they leave out. Its sslmode, sslrootcert, sslcert and sslkey work as in libpq.
	DSN string
	// Host, Port, Database and User replace what the DSN says when they are set.
	Host     string
	Port     uint16
	Database string
	User     string
	// PasswordFile is a file that holds the password, read again at each new connection (a rotated password needs no restart). Empty
	// means the DSN's password, a passfile, or none (a client certificate).
	PasswordFile string
	// TLSCA, TLSCert and TLSKey are PEM files: the certificate authority of the server, and the client certificate and its key. With
	// TLSCA set the driver makes its own TLS configuration, which verifies the server's certificate and name (sslmode verify-full),
	// presents the client certificate when TLSCert and TLSKey are set, and reads the certificate and the key again at each new connection,
	// so that a rotated certificate is used without a restart. TLSCert and TLSKey without TLSCA are refused: a client certificate goes
	// only to a server the driver has verified.
	TLSCA   string
	TLSCert string
	TLSKey  string
	// TLSServerName is the name the server's certificate must hold; empty is the host.
	TLSServerName string
	// MaxConns is the size of the connection pool; 0 is pgx's default.
	MaxConns int32
}

// PoolConfig is the pgx pool configuration of the settings. Every session sets synchronous_commit to on, whatever the server's default,
// so that a commit is acknowledged only once it is durable as the server is configured (record 0029).
func (s Settings) PoolConfig() (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(s.DSN)
	if err != nil {
		// pgx's message may quote the connection string, password included: say only that it did not parse.
		var pe *pgconn.ParseConfigError
		if errors.As(err, &pe) {
			return nil, errors.New("postgres: the connection string does not parse")
		}
		return nil, fmt.Errorf("postgres: the connection settings: %w", err)
	}
	cc := cfg.ConnConfig
	if s.Host != "" {
		cc.Host = s.Host
		// One host: the fallbacks of the DSN name others.
		cc.Fallbacks = nil
	}
	if s.Port != 0 {
		cc.Port = s.Port
		for _, fb := range cc.Fallbacks {
			fb.Port = s.Port
		}
	}
	if s.Database != "" {
		cc.Database = s.Database
	}
	if s.User != "" {
		cc.User = s.User
	}
	if s.MaxConns > 0 {
		cfg.MaxConns = s.MaxConns
	}
	if cc.RuntimeParams == nil {
		cc.RuntimeParams = map[string]string{}
	}
	cc.RuntimeParams["synchronous_commit"] = "on"
	if cc.RuntimeParams["application_name"] == "" {
		cc.RuntimeParams["application_name"] = "atoom-store-postgres"
	}
	if s.PasswordFile != "" {
		file := s.PasswordFile
		if _, err := readPassword(file); err != nil {
			return nil, err
		}
		cfg.BeforeConnect = func(_ context.Context, c *pgx.ConnConfig) error {
			pw, err := readPassword(file)
			if err != nil {
				return err
			}
			c.Password = pw
			return nil
		}
	}
	if err := s.applyTLS(cc); err != nil {
		return nil, err
	}
	return cfg, nil
}

func readPassword(file string) (string, error) {
	b, err := os.ReadFile(file) //nolint:gosec // the host names the file
	if err != nil {
		return "", fmt.Errorf("postgres: read the password file: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// applyTLS puts the driver's own TLS configuration on the connection and on every fallback, when the settings name a certificate
// authority. A fallback without TLS (sslmode prefer or allow) is dropped: with a CA named, the driver never speaks in the clear.
//
// The client certificate is not left to pgx. From pgx 5.13.0 a certificate that a connection string names by file is kept outside
// TLSConfig, so a configuration that replaces TLSConfig drops it with no error; here the certificate is in the configuration the driver
// builds (GetClientCertificate), so it reaches the handshake whichever pgx is linked. The test tls_test.go holds it to that.
func (s Settings) applyTLS(cc *pgx.ConnConfig) error {
	if s.TLSCA == "" {
		if s.TLSCert != "" || s.TLSKey != "" {
			return errors.New("postgres: a client certificate needs the server's certificate authority (TLSCA, --tls-ca)")
		}
		return nil
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		return errors.New("postgres: a client certificate needs both the certificate and its key (TLSCert and TLSKey)")
	}
	pem, err := os.ReadFile(s.TLSCA)
	if err != nil {
		return fmt.Errorf("postgres: read the certificate authority: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("postgres: the certificate authority file holds no PEM certificate")
	}
	base := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if s.TLSCert != "" {
		cert, key := s.TLSCert, s.TLSKey
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			return fmt.Errorf("postgres: the client certificate: %w", err)
		}
		base.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(cert, key)
			if err != nil {
				return nil, fmt.Errorf("postgres: the client certificate: %w", err)
			}
			return &c, nil
		}
	}
	forHost := func(host string) *tls.Config {
		c := base.Clone()
		c.ServerName = s.TLSServerName
		if c.ServerName == "" {
			c.ServerName = host
		}
		return c
	}
	cc.TLSConfig = forHost(cc.Host)
	kept := cc.Fallbacks[:0]
	for _, fb := range cc.Fallbacks {
		if fb.TLSConfig == nil {
			continue
		}
		fb.TLSConfig = forHost(fb.Host)
		kept = append(kept, fb)
	}
	cc.Fallbacks = kept
	return nil
}

// Open makes the pool of the settings. It connects lazily: the first call, or EnsureSchema, reaches the server.
func Open(ctx context.Context, s Settings) (*pgxpool.Pool, error) {
	cfg, err := s.PoolConfig()
	if err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}
