// Package ssm is the AWS Systems Manager Parameter Store driver of the source port of atoom, atoom.source.v1alpha1.SourceService, in Go:
// the secret source contract (and the source of small values) over the parameters of one account and region. The Go module is
// github.com/truvity/atoom/source/ssm. A Go program, a Lambda function for one, links it and mounts its handler in its own process; the
// thin main (cmd/ssm) serves it on a UNIX socket.
//
//   - A value is asked for by a kebab-case name (upstream-workforce, site). The name is the last segment of a parameter below the path the
//     host gives ([Options.Path], /example/devel gives /example/devel/<name>), or a top-level parameter of that name when there is no path,
//     unless [Options.Parameters] maps it to another parameter (a full name or an ARN). The driver returns the value that Parameter Store
//     holds, decrypted when it is a SecureString, and never parses it.
//   - The version label is made of the parameter's version and its modification time, never of the value: a secret's label tells nothing
//     about the secret, and it moves when the parameter is written again, or deleted and made anew (which starts its version at 1 again).
//   - Every read is one GetParameter, with decryption. Nothing is kept between two reads: no value is held in the driver's memory longer than
//     the answer that carries it.
//   - Capabilities says NONE: Parameter Store has no change notification that reaches a running process. A host that wants a newer value
//     reads again on its own clock. Watch is unimplemented.
//
// It is a library and a thin main. The library is the Connect handler and the logic behind it: [New] takes a Parameter Store client ([API];
// *ssm.Client of the AWS SDK is one) and returns a [Service] that a program mounts in-process (docs/in-process.md of socket), on a server of
// its own ([Service.Handler]), or on a server that the host provides ([Run]).
package ssm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"

	"github.com/truvity/atoom/common/refusal"
	sourcev1alpha1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	"github.com/truvity/atoom/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
)

// ValueMax is the size over which a value is refused, the same as the file and AppConfig drivers'. Parameter Store itself holds at most
// 4 KB in a standard parameter and 8 KB in an advanced one, so a real parameter never reaches it: a signed document larger than that
// belongs in AppConfig (source/appconfig).
const ValueMax = 4 * 1024 * 1024

// The reasons a read is refused. [Service] turns each into a Connect code and a Refusal reason.
var (
	// ErrName is a name that is not a kebab-case name.
	ErrName = errors.New("ssm: the name is not a kebab-case name")
	// ErrAbsent is a name with no parameter.
	ErrAbsent = errors.New("ssm: no such parameter")
	// ErrBound is a value over [ValueMax].
	ErrBound = errors.New("ssm: the value is over the limit")
	// ErrEngine is a failure of Parameter Store (or of KMS behind a SecureString); the error it wraps is for the operator's log.
	ErrEngine = errors.New("ssm: Parameter Store failed")
)

// API is the part of the Parameter Store client the driver calls; *ssm.Client of the AWS SDK is one.
type API interface {
	GetParameter(ctx context.Context, in *awsssm.GetParameterInput, opts ...func(*awsssm.Options)) (*awsssm.GetParameterOutput, error)
}

// Options are what the driver needs.
type Options struct {
	// SSM is the Parameter Store client. Required.
	SSM API
	// Path is the hierarchy the names are read below: "/example/devel" reads the name site from the parameter /example/devel/site. It
	// starts with "/", and a "/" at its end is dropped. Empty reads a name from the top-level parameter of that name. It is a resource that
	// the host names, nothing the driver knows the meaning of. Optional.
	Path string
	// Parameters maps a name to its parameter, a full parameter name or an ARN, for a parameter that is not <Path>/<name> (one in another
	// hierarchy, or whose last segment is not kebab-case). A name not in the map is read below Path. Optional.
	Parameters map[string]string
	// Logger receives every line the driver writes. nil means slog.Default(), read at each line; the host decides where the lines go,
	// or that they go nowhere.
	Logger *slog.Logger
}

// Host is what a program that runs the driver provides.
type Host struct {
	// Serve serves h at path on the host's server until ctx ends. For a socket it is a closure around socket.Serve.
	Serve func(ctx context.Context, path string, h http.Handler) error
	// HandlerOptions are the Connect options of the handler: the read limit, the interceptors of the host.
	HandlerOptions []connect.HandlerOption
}

// Value is a value as Parameter Store holds it.
type Value struct {
	// Data is the value, decrypted when the parameter is a SecureString.
	Data []byte
	// Version is the label: the parameter's version and its modification time (see [label]).
	Version string
}

// Service is the source of the parameters below one path: the SourceService.
type Service struct {
	sourcev1alpha1connect.UnimplementedSourceServiceHandler
	api        API
	path       string
	parameters map[string]string
	logger     *slog.Logger
}

var _ sourcev1alpha1connect.SourceServiceHandler = (*Service)(nil)

// ErrOptions is an [Options] that cannot make a driver.
var ErrOptions = errors.New("ssm: the options are incomplete")

// New makes the service of the parameters in opts. It makes no call: every read is one.
func New(opts Options) (*Service, error) {
	if opts.SSM == nil {
		return nil, errors.Join(ErrOptions, errors.New("ssm: Options.SSM is required"))
	}
	path := strings.TrimSuffix(opts.Path, "/")
	if opts.Path != "" && !ValidPath(path) {
		return nil, errors.Join(ErrOptions, errors.New("ssm: Options.Path is a parameter hierarchy: it starts with /, and each segment is letters, digits, _, . and -"))
	}
	parameters := make(map[string]string, len(opts.Parameters))
	for name, p := range opts.Parameters {
		if !ValidName(name) || p == "" {
			return nil, errors.Join(ErrOptions, errors.New("ssm: Options.Parameters maps kebab-case names to non-empty parameters"))
		}
		parameters[name] = p
	}
	return &Service{api: opts.SSM, path: path, parameters: parameters, logger: opts.Logger}, nil
}

// ValidName reports whether name is a kebab-case name: 1 to 63 characters of lower-case letters, digits and "-", starting with a letter
// (the rule of the file and AppConfig drivers, so that one name reads the same value from any of them).
func ValidName(name string) bool {
	if name == "" || len(name) > 63 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ValidPath reports whether path is a parameter hierarchy with no "/" at its end: "/" and then segments of letters, digits, "_", "." and
// "-", separated by one "/", at most 900 characters (Parameter Store allows 1011 for a whole name, and the name is added to it).
func ValidPath(path string) bool {
	if len(path) < 2 || len(path) > 900 || path[0] != '/' {
		return false
	}
	for seg := range strings.SplitSeq(path[1:], "/") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '.' && c != '-' {
				return false
			}
		}
	}
	return true
}

// Parameter is the parameter that the name is read from: the mapped one, <Path>/<name>, or the name itself when there is no path.
func (s *Service) Parameter(name string) string {
	if p, ok := s.parameters[name]; ok {
		return p
	}
	if s.path == "" {
		return name
	}
	return s.path + "/" + name
}

// Value returns the value of the name, with one GetParameter (decrypted).
//
// It returns [ErrName] for a name that is not kebab-case, [ErrAbsent] for a name with no parameter, [ErrBound] for a value over [ValueMax]
// and an error that wraps [ErrEngine] for a failure of Parameter Store or of the decryption.
func (s *Service) Value(ctx context.Context, name string) (Value, error) {
	if !ValidName(name) {
		return Value{}, ErrName
	}
	out, err := s.api.GetParameter(ctx, &awsssm.GetParameterInput{Name: aws.String(s.Parameter(name)), WithDecryption: aws.Bool(true)})
	if err != nil {
		return Value{}, classify(err)
	}
	p := out.Parameter
	if p == nil || p.Value == nil {
		return Value{}, errors.Join(ErrEngine, errors.New("ssm: GetParameter gave no value"))
	}
	if len(*p.Value) > ValueMax {
		return Value{}, ErrBound
	}
	return Value{Data: []byte(*p.Value), Version: label(p.Version, p.LastModifiedDate)}, nil
}

// code is the error code of an AWS error, or "".
func code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// classify turns an error of the Parameter Store client into the driver's own.
func classify(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case code(err) == "ParameterNotFound", code(err) == "ParameterVersionNotFound":
		return ErrAbsent
	default:
		return errors.Join(ErrEngine, err)
	}
}

// label is the version label: the parameter's version and its modification time in milliseconds since the epoch, "<version>.<ms>". The
// version alone would repeat when a parameter is deleted and made anew; the time tells the two apart. Neither is a hash of the value.
func label(version int64, modified *time.Time) string {
	v := strconv.FormatInt(version, 10)
	if modified == nil {
		return v
	}
	return v + "." + strconv.FormatInt(modified.UnixMilli(), 10)
}

// Handler returns the Connect handler of the source service, to mount on a server or an in-memory transport.
func (s *Service) Handler(opts ...connect.HandlerOption) (string, http.Handler) {
	return sourcev1alpha1connect.NewSourceServiceHandler(s, opts...)
}

// Run serves the source port on the host's server until ctx ends.
func Run(ctx context.Context, opts Options, host Host) error {
	if host.Serve == nil {
		return errors.New("ssm: the host has no Serve")
	}
	svc, err := New(opts)
	if err != nil {
		return err
	}
	path, h := svc.Handler(host.HandlerOptions...)
	return host.Serve(ctx, path, h)
}

// log is the logger of the driver: the host's Options.Logger, or slog.Default() read now when the host gave none.
func (s *Service) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

// refuse is the Connect error of an error of a read; the field at fault is the request's name.
func (s *Service) refuse(err error) error {
	switch {
	case errors.Is(err, ErrName):
		return refusal.New(connect.CodeInvalidArgument, "schema", "name")
	case errors.Is(err, ErrAbsent):
		return refusal.New(connect.CodeNotFound, "absent", "name")
	case errors.Is(err, ErrBound):
		return refusal.New(connect.CodeFailedPrecondition, "bound", "name")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		// The message is the reason only, never the text of Parameter Store: that is for the operator's log. It holds no value.
		s.log().Error("Parameter Store failed", "err", err)
		return refusal.New(connect.CodeUnavailable, "engine", "")
	}
}

// Capabilities says that the source is not watched: a newer value is read on the host's clock.
func (s *Service) Capabilities(_ context.Context, _ *connect.Request[sourcev1alpha1.CapabilitiesRequest]) (*connect.Response[sourcev1alpha1.CapabilitiesResponse], error) {
	return connect.NewResponse(&sourcev1alpha1.CapabilitiesResponse{Watch: sourcev1alpha1.Watch_NONE}), nil
}

// Read returns the value of a name and its label, or nothing but the label when the caller holds it already.
func (s *Service) Read(ctx context.Context, req *connect.Request[sourcev1alpha1.ReadRequest]) (*connect.Response[sourcev1alpha1.ReadResponse], error) {
	v, err := s.Value(ctx, req.Msg.GetName())
	if err != nil {
		return nil, s.refuse(err)
	}
	res := &sourcev1alpha1.ReadResponse{Version: v.Version}
	if held := req.Msg.GetIfNoneMatch(); held != "" && held == v.Version {
		res.Unchanged = true
	} else {
		res.Data = v.Data
	}
	return connect.NewResponse(res), nil
}

// Watch is unimplemented: Parameter Store tells a running process of no change.
func (s *Service) Watch(_ context.Context, _ *connect.Request[sourcev1alpha1.SourceWatchRequest], _ *connect.ServerStream[sourcev1alpha1.SourceWatchResponse]) error {
	return refusal.New(connect.CodeUnimplemented, "rule", "name")
}
