// Package socket serves an HTTP handler (a Connect handler, or several behind a mux) on a UNIX socket, behind a guard: the peer
// uid that the kernel reports for each connection must be in an allowed set, and a call from any other uid is refused with the
// Refusal reason "caller" before its message is read. It also gives the socket its group and mode, and hands the peer to the handler.
//
// It is the host plumbing of atoom's Go thin mains (the key and store drivers). Nothing in it knows who a uid is: a host that names
// its callers maps the Peer it is handed to a name of its own. The Rust twin is the crate atoom-socket.
//
//   - [Serve] listens on Config.Socket and serves a handler until the context ends. A stale socket file is replaced; a live
//     one, a symlink or another kind of file is refused. The socket has its group and mode from the moment it is reachable (it is made
//     under a temporary name and renamed).
//   - The context of a handler carries the correlation id of the request and the deadline of the caller, to hand down to the calls it
//     makes: see the package github.com/truvity/atoom/common/call.
//   - [Allow] says who may call: the uid of this process (the default), exactly the listed uids, every uid, or the host's own rule
//     ([AllowFunc]), a function of the peer and the procedure that admits a call or names the reason of its refusal.
//   - Config.OnRefused is told of every call the guard refuses, for a host that audits its refusals; Config.DefaultDeadline gives a
//     call that carries no deadline one.
//   - The package github.com/truvity/atoom/socket/restart is the restart back-off of a program run by systemd.
//   - [PeerFromContext] is the caller of the call that a handler is serving.
//   - [ServeTLS] is the network listener (record 0027): TCP with TLS 1.3, the server certificate reloaded from its files, and the same
//     guard behind an [Authenticator] that says, for every request before its message is decoded, which workload called. A refusal of
//     it is unauthenticated with the reason "token" (unavailable, "keys", while it cannot verify). [AllowCaller] is the host's rule on
//     both listeners and [CallerFromContext] the caller of a call on either; [PeerFromContext] is false on the network listener.
//   - [DialTLS] is the client of the network listener: a CA file, a server name apart from the dialled address, and a token file read at
//     each call or a client certificate.
//   - The package github.com/truvity/atoom/socket/satoken verifies projected Kubernetes ServiceAccount tokens against the issuer's key
//     set; [TokenAuthenticator] is its Authenticator, and [TLSFlags] registers the flags of the network listener (--listen, --tls-cert,
//     --tls-key, --token-issuer, --token-audience, --token-jwks-url, --token-jwks-ca, --token-jwks-bearer-file, --token-max-lifetime).
//   - The package github.com/truvity/atoom/socket/spiffe verifies SPIFFE workload certificates against a trust bundle file;
//     [SPIFFEAuthenticator] is its Authenticator, and the flags --spiffe-trust-domain, --spiffe-cluster and --spiffe-bundle select it instead of tokens.
//   - The package github.com/truvity/atoom/socket/sockettest is test support for a host of the network listener: a TEST ONLY CA and a
//     fake issuer of tokens.
//   - [Flags] registers the flags --allow-uid, --allow-any-uid, --socket-gid and --socket-mode on a flag set, so that every thin main
//     spells them the same.
//   - [LambdaMain] is the Lambda extension mode of a thin main (record 0038). The package github.com/truvity/atoom/socket/lambdahost is
//     the Lambda entry point of a Go host (record 0054): its handler for HTTP events, and named jobs for its scheduled work.
//
// Peer credentials are SO_PEERCRED on Linux and LOCAL_PEERCRED (the getpeereid call) on macOS and FreeBSD. On any other system
// they cannot be read, and then only [AllowAnyUID] serves a call.
package socket
