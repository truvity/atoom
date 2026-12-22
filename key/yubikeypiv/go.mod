module github.com/truvity/atoom/key/yubikeypiv

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/go-piv/piv-go/v2 v2.6.0
	github.com/truvity/atoom/common v0.22.1
	github.com/truvity/atoom/key v0.22.1
	github.com/truvity/atoom/key/conformance v0.22.1
	github.com/truvity/atoom/key/pinrelease v0.22.1
	github.com/truvity/atoom/key/pivattest v0.22.1
	github.com/truvity/atoom/key/slotplan v0.22.1
	github.com/truvity/atoom/socket v0.22.1
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/truvity/atoom/strictjson v0.22.1 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
