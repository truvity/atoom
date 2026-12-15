package socket

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/truvity/atoom/socket/satoken"
	"github.com/truvity/atoom/socket/spiffe"
)

// TLSFlags holds the flags of the network listener, as [Flags] holds those of the UNIX socket (record 0027). No environment variable
// is read.
//
//	--listen ADDR                 the TCP address to listen on, host:port
//	--tls-cert FILE               the server certificate (PEM, with its chain), reloaded when it changes
//	--tls-key FILE                its key (PEM)
//	--token-issuer URL            the cluster's ServiceAccount token issuer (iss), compared as an exact string
//	--token-audience NAME         the audience of this service, which a token must hold
//	--token-jwks-url URL          the key set's https URL; default: the issuer's discovery document
//	--token-jwks-ca FILE          the CA file the key set's server is verified against; default: the system's roots
//	--token-jwks-bearer-file FILE a bearer token sent with the fetch of the key set (the pod's own token, for the API server's)
//	--token-max-lifetime DURATION the longest lifetime of a token (exp - iat) accepted; default 24h
//	--spiffe-trust-domain NAME    the trust domain of the SPIFFE workload certificates accepted, in place of tokens
//	--spiffe-cluster NAME         the cluster of those workloads, the <cluster> of spiffe://<trust-domain>/k8s/<cluster>/ns/<ns>/sa/<sa>
//	--spiffe-bundle FILE          the PEM file of that trust domain's CA certificates, read again every 30 seconds
//
// The configuration selects the authenticator: the --token-* flags verify projected ServiceAccount tokens ([TokenAuthenticator]); the
// three --spiffe-* flags, given together and with no --token-* flag, verify SPIFFE workload certificates ([SPIFFEAuthenticator]). The
// host names its callers and sets TLSConfig.Allow with [AllowCaller]; ServeTLS refuses a configuration without it.
type TLSFlags struct {
	listen, cert, key           string
	issuer, audience            string
	jwksURL, jwksCA, jwksBearer string
	maxLifetime                 time.Duration
	lifetimeSet                 bool
	trustDomain, cluster        string
	bundle                      string
}

// Register adds the flags to fs. Call it before fs.Parse, and [TLSFlags.Config] after.
func (f *TLSFlags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.listen, "listen", "", "the TCP address of the network listener, host:port")
	fs.StringVar(&f.cert, "tls-cert", "", "the PEM file of the server certificate, with its chain; reloaded when it changes")
	fs.StringVar(&f.key, "tls-key", "", "the PEM file of the server certificate's key")
	fs.StringVar(&f.issuer, "token-issuer", "", "the issuer of the projected ServiceAccount tokens (iss), as an exact string")
	fs.StringVar(&f.audience, "token-audience", "", "the audience of this service, which a token must hold")
	fs.StringVar(&f.jwksURL, "token-jwks-url", "", "the https URL of the issuer's key set (default: the issuer's discovery document)")
	fs.StringVar(&f.jwksCA, "token-jwks-ca", "", "the PEM file of the CAs of the key set's server (default: the system's roots)")
	fs.StringVar(&f.jwksBearer, "token-jwks-bearer-file", "", "a file whose token is sent as a bearer token with the fetch of the key set")
	f.maxLifetime = satoken.DefaultMaxLifetime
	fs.Func("token-max-lifetime", "the longest lifetime (exp - iat) of a token accepted (default 24h)", func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return errors.New("a positive duration")
		}
		f.maxLifetime, f.lifetimeSet = d, true
		return nil
	})
	fs.StringVar(&f.trustDomain, "spiffe-trust-domain", "", "the trust domain of the SPIFFE workload certificates accepted, in place of tokens")
	fs.StringVar(&f.cluster, "spiffe-cluster", "", "the cluster of the SPIFFE workloads accepted, the <cluster> of the ID's path (with --spiffe-trust-domain)")
	fs.StringVar(&f.bundle, "spiffe-bundle", "", "the PEM file of the trust domain's CA certificates (with --spiffe-trust-domain)")
}

// Config makes the configuration of the network listener from the flags, or says what is wrong with them (the caller treats that as
// a usage error). A verifier of tokens starts fetching the issuer's key set in the background, and a verifier of SPIFFE certificates
// reads its bundle again every 30 seconds, until ctx ends; TLSConfig.Ready says when the authenticator can verify. Allow is left to
// the host.
func (f *TLSFlags) Config(ctx context.Context) (TLSConfig, error) {
	switch {
	case f.listen == "":
		return TLSConfig{}, errors.New("--listen is required")
	case f.cert == "" || f.key == "":
		return TLSConfig{}, errors.New("--tls-cert and --tls-key are required")
	}
	cfg := TLSConfig{Listen: f.listen, CertFile: f.cert, KeyFile: f.key}
	tokens := f.issuer != "" || f.audience != "" || f.jwksURL != "" || f.jwksCA != "" || f.jwksBearer != "" || f.lifetimeSet
	certificates := f.trustDomain != "" || f.cluster != "" || f.bundle != ""
	switch {
	case tokens && certificates:
		return TLSConfig{}, errors.New("the --token-* flags and the --spiffe-* flags exclude each other: one authenticator")
	case certificates:
		if f.trustDomain == "" || f.cluster == "" || f.bundle == "" {
			return TLSConfig{}, errors.New("--spiffe-trust-domain, --spiffe-cluster and --spiffe-bundle go together")
		}
		v, err := spiffe.New(ctx, spiffe.Options{TrustDomain: f.trustDomain, Cluster: f.cluster, BundleFile: f.bundle})
		if err != nil {
			return TLSConfig{}, err
		}
		cfg.Authenticator = SPIFFEAuthenticator(v)
		return cfg, nil
	case f.issuer == "" || f.audience == "":
		return TLSConfig{}, errors.New("--token-issuer and --token-audience are required (or --spiffe-trust-domain, --spiffe-cluster and --spiffe-bundle)")
	}
	v, err := satoken.New(ctx, satoken.Options{
		Issuer:         f.issuer,
		Audience:       f.audience,
		JWKSURL:        f.jwksURL,
		JWKSCAFile:     f.jwksCA,
		JWKSBearerFile: f.jwksBearer,
		MaxLifetime:    f.maxLifetime,
	})
	if err != nil {
		return TLSConfig{}, err
	}
	cfg.Authenticator = TokenAuthenticator(v)
	return cfg, nil
}
