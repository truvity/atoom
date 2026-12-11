module github.com/truvity/atoom/store/postgres

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/jackc/pgx/v5 v5.12.0 // below 5.13.0, which drops a file-backed client certificate when TLSConfig is replaced (config.go)
	github.com/truvity/atoom/common v0.16.1
	github.com/truvity/atoom/driver v0.16.1
	github.com/truvity/atoom/socket v0.16.1
	github.com/truvity/atoom/store v0.16.1
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.43.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)
