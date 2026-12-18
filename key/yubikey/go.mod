module github.com/truvity/atoom/key/yubikey

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/truvity/atoom/common v0.21.0
	github.com/truvity/atoom/key v0.21.0
	github.com/truvity/atoom/key/conformance v0.21.0
	github.com/truvity/atoom/key/pivattest v0.21.0
	github.com/truvity/atoom/key/slotplan v0.21.0
	github.com/truvity/atoom/key/usbccid v0.21.0
	golang.org/x/sys v0.50.0
	google.golang.org/protobuf v1.36.12
)

require github.com/truvity/atoom/strictjson v0.21.0 // indirect
