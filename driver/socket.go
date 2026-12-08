package driver

import (
	"context"
	"net"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/call"
	atoomsocket "github.com/truvity/atoom/socket"
)

// socketSettings are the settings of the socket entry.
type socketSettings struct {
	// Path is the UNIX socket the driver serves on. Required.
	Path string `json:"path"`
}

// Socket is the entry of a driver that serves the port on a UNIX socket (record 0037, rule 3): a thin main of atoom's, a sidecar, a driver
// in another language, a card on another node. A host needs no code for one driver of the port: it adds this entry once and names the
// socket in its settings (`path`; the shorthand `name:PATH` of [Registry.OpenSpec] sets it).
//
// newClient is the generated constructor of the port's client (`storev1alpha1connect.NewItemServiceClient`); it is what makes the entry
// generic. Open dials the socket at start, so a path that nobody serves is [ErrUnreachable] there and not at the first call, and the
// registry's check then asks the driver for its Capabilities.
func Socket[C any](name, port string, newClient func(connect.HTTPClient, string, ...connect.ClientOption) C) Entry[C] {
	return Entry[C]{
		Name: name,
		Port: port,
		Arg:  "path",
		Open: func(ctx context.Context, settings Settings) (C, func(), error) {
			var zero C
			s, err := Decode[socketSettings](settings)
			if err != nil {
				return zero, nil, err
			}
			if s.Path == "" {
				return zero, nil, fail(ErrSettings, nil, "settings refused: the socket needs a path")
			}
			var d net.Dialer
			dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			conn, err := d.DialContext(dctx, "unix", s.Path)
			if err != nil {
				return zero, nil, fail(ErrUnreachable, err, "the socket does not answer")
			}
			_ = conn.Close()
			hc := atoomsocket.Client(s.Path)
			return newClient(hc, "http://"+port, call.ClientOptions()...), hc.CloseIdleConnections, nil
		},
	}
}
