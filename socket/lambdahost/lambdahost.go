package lambdahost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/truvity/atoom/common/harden"
)

// JobEventType is the type of the event that runs a job: {"type": "atoom.job", "job": "<name>"}.
const JobEventType = "atoom.job"

// Job is one run of a host's scheduled work. It must be idempotent: a scheduler may deliver it twice, late, or twice at once.
type Job func(ctx context.Context) error

// jobName is the form of a job's name: lower-case letters, digits, '.', '_' and '-', starting and ending with a letter or a digit, at
// most 64 characters ("token.mint", "token.reconcile").
var jobName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$`)

// Options are what a host serves on Lambda.
type Options struct {
	// Handler serves the HTTP events. Nil when the function serves no HTTP (a function of jobs only, such as a minter): an HTTP event is
	// then refused.
	Handler http.Handler
	// Jobs are the host's scheduled work by name. A job event that names another is refused.
	Jobs map[string]Job
}

// Handler is the Lambda handler of a host. Its Invoke is the method of aws-lambda-go's lambda.Handler, so a host starts it with
// lambda.StartHandler(h).
type Handler struct {
	handler http.Handler
	jobs    map[string]Job
}

// New checks the options and makes the handler. It refuses options with no handler and no job, a job with an invalid name or no function,
// and a handler that serves /debug/pprof/ or /debug/vars: a function URL is reachable from outside, so New runs harden.CheckNoDebug on
// the handler, which sends it a GET of each path and wants a 404.
func New(o Options) (*Handler, error) {
	if o.Handler == nil && len(o.Jobs) == 0 {
		return nil, errors.New("lambdahost: no handler and no job: the function would serve nothing")
	}
	if o.Handler != nil {
		if err := harden.CheckNoDebug(o.Handler); err != nil {
			return nil, fmt.Errorf("lambdahost: %w", err)
		}
	}
	jobs := make(map[string]Job, len(o.Jobs))
	for name, j := range o.Jobs {
		if !jobName.MatchString(name) {
			return nil, fmt.Errorf("lambdahost: the job name %q is not of the form %s", name, jobName)
		}
		if j == nil {
			return nil, fmt.Errorf("lambdahost: the job %q has no function", name)
		}
		jobs[name] = j
	}
	return &Handler{handler: o.Handler, jobs: jobs}, nil
}

// ErrUnknownEvent is the error of an event that is neither an HTTP event nor a job event.
var ErrUnknownEvent = errors.New("lambdahost: the event is neither an HTTP event of payload 2.0 nor a job event")

// ErrNoHTTP is the error of an HTTP event on a function that serves no HTTP.
var ErrNoHTTP = errors.New("lambdahost: an HTTP event, and this function serves no HTTP")

// ErrUnknownJob is wrapped by the error of a job event that names no job of the function.
var ErrUnknownJob = errors.New("lambdahost: no such job")

// shape is what tells the events apart: the top level of the event only.
type shape struct {
	Type           string `json:"type"`
	Version        string `json:"version"`
	RequestContext *struct {
		HTTP *struct {
			Method string `json:"method"`
		} `json:"http"`
	} `json:"requestContext"`
}

// jobEvent is the whole job event: nothing else is taken.
type jobEvent struct {
	Type string `json:"type"`
	Job  string `json:"job"`
}

// jobResult is the answer of a job that ran.
type jobResult struct {
	Job string `json:"job"`
	OK  bool   `json:"ok"`
}

// Invoke runs one invocation: it serves an HTTP event with the handler, runs the job a job event names, and refuses anything else.
func (h *Handler) Invoke(ctx context.Context, payload []byte) ([]byte, error) {
	var s shape
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, ErrUnknownEvent
	}
	switch {
	case s.Type == JobEventType:
		return h.runJob(ctx, payload)
	case s.Version == "2.0" && s.RequestContext != nil && s.RequestContext.HTTP != nil && s.RequestContext.HTTP.Method != "":
		if h.handler == nil {
			return nil, ErrNoHTTP
		}
		return h.serveHTTP(ctx, payload)
	default:
		return nil, ErrUnknownEvent
	}
}

func (h *Handler) runJob(ctx context.Context, payload []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	var ev jobEvent
	if err := d.Decode(&ev); err != nil {
		return nil, fmt.Errorf("lambdahost: a job event is {\"type\": %q, \"job\": \"<name>\"} and nothing else: %w", JobEventType, err)
	}
	j, ok := h.jobs[ev.Job]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownJob, ev.Job)
	}
	if err := j(ctx); err != nil {
		return nil, fmt.Errorf("lambdahost: the job %q: %w", ev.Job, err)
	}
	return json.Marshal(jobResult{Job: ev.Job, OK: true})
}
