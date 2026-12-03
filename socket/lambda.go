package socket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The Lambda extension mode of a thin main (record 0038). A Lambda function's layer puts the executable at /opt/extensions/atoom-<id>, and
// Lambda starts it there with no argument and the address of the Extensions API in AWS_LAMBDA_RUNTIME_API. The program then:
//
//   - takes the flags it serves with from the environment variable ATOOM_<ID>_ARGS, a JSON array of strings (the id in capitals, its
//     dashes turned into underscores: ATOOM_KEY_AWSKMS_ARGS), and serves on /tmp/atoom/<id>.sock unless the array names --socket;
//   - registers with the Extensions API for the SHUTDOWN event once its socket answers, so that the function's runtime starts after the
//     driver is ready;
//   - waits for the next event, and on SHUTDOWN stops as on SIGTERM.
//
// The switch is the Extensions API itself: a program started with arguments, or without AWS_LAMBDA_RUNTIME_API, runs as it always did.
// Nothing here knows a function, an account or a region (record 0021).

// LambdaRuntimeAPIEnv is the environment variable in which Lambda gives an extension the address (host:port) of its APIs.
const LambdaRuntimeAPIEnv = "AWS_LAMBDA_RUNTIME_API"

// LambdaSocketDir is the directory of the default socket of an extension: /tmp is the one writable directory of a Lambda function,
// shared by the function and its extensions.
const LambdaSocketDir = "/tmp/atoom"

// lambdaPoll is how often an extension tries its socket before it registers.
const lambdaPoll = 20 * time.Millisecond

// LambdaArgsEnv is the name of the environment variable that holds the flags of the extension atoom-<id>: ATOOM_<ID>_ARGS.
func LambdaArgsEnv(id string) string {
	return "ATOOM_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_ARGS"
}

// LambdaExtensionArgs reads the flags of the extension atoom-<id> from ATOOM_<ID>_ARGS (unset or empty is no flag) and adds
// --socket /tmp/atoom/<id>.sock when they name no socket. It returns the flags and the socket they serve on.
func LambdaExtensionArgs(id string, getenv func(string) string) ([]string, string, error) {
	var args []string
	if raw := strings.TrimSpace(getenv(LambdaArgsEnv(id))); raw != "" {
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			return nil, "", fmt.Errorf("%s is not a JSON array of strings", LambdaArgsEnv(id))
		}
	}
	if path, ok := socketFlag(args); ok {
		if path == "" {
			return nil, "", fmt.Errorf("%s names --socket without a path", LambdaArgsEnv(id))
		}
		return args, path, nil
	}
	path := filepath.Join(LambdaSocketDir, id+".sock")
	return append(args, "--socket", path), path, nil
}

// socketFlag finds --socket (or -socket, as Go's flag package also reads it) in args, with its value.
func socketFlag(args []string) (string, bool) {
	for i, a := range args {
		name, value, eq := strings.Cut(a, "=")
		if name != "--socket" && name != "-socket" {
			continue
		}
		if eq {
			return value, true
		}
		if i+1 < len(args) {
			return args[i+1], true
		}
		return "", true
	}
	return "", false
}

// LambdaMain runs a thin main. argv is the whole command line (os.Args); command is put before the flags of an extension (the
// subcommand that serves, "serve" in every Go thin main); run is the thin main given its arguments, returning its exit status. Started
// with arguments, or with no Extensions API, it is run(argv[1:]). Started by Lambda as an extension, it is run(command + the flags of
// ATOOM_<ID>_ARGS), while the extension registers once the socket answers and stops the program on SHUTDOWN.
func LambdaMain(argv, command []string, stderr io.Writer, run func(args []string) int) int {
	api := os.Getenv(LambdaRuntimeAPIEnv)
	if len(argv) != 1 || api == "" {
		return run(argv[1:])
	}
	name := filepath.Base(argv[0])
	id, ok := strings.CutPrefix(name, "atoom-")
	if !ok || id == "" {
		_, _ = fmt.Fprintf(stderr, "%s: a Lambda extension is named atoom-<id>\n", name)
		return 2
	}
	args, path, err := LambdaExtensionArgs(id, os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 2
	}
	if filepath.Dir(path) == LambdaSocketDir {
		if err := os.MkdirAll(LambdaSocketDir, 0o700); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %s: %v\n", name, LambdaSocketDir, err)
			return 1
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failed := make(chan error, 1)
	go func() {
		err := RunLambdaExtension(ctx, api, name, path, terminate)
		if err != nil && ctx.Err() == nil {
			failed <- err
			// The extension cannot go on: the program stops as on SHUTDOWN, and exits with a failure below.
			terminate()
		}
	}()
	code := run(append(append([]string{}, command...), args...))
	select {
	case err := <-failed:
		_, _ = fmt.Fprintf(stderr, "%s: the Lambda extension: %v\n", name, err)
		if code == 0 {
			code = 1
		}
	default:
	}
	return code
}

// terminate sends SIGTERM to this process: a thin main stops on it, and shuts its socket down as it does under systemd.
func terminate() {
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}

// RunLambdaExtension is the extension's side of the Extensions API at api (host:port): it waits until the socket at path answers,
// registers as name for the SHUTDOWN event, and waits for the next event; on SHUTDOWN it calls stop and returns nil. It returns an
// error when the API refuses or cannot be reached, and ctx's error when ctx ends first.
func RunLambdaExtension(ctx context.Context, api, name, path string, stop func()) error {
	for {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err == nil {
			_ = c.Close()
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(lambdaPoll):
		}
	}
	base := "http://" + api + "/2020-01-01/extension"
	// No timeout: the next event comes when Lambda shuts the environment down, which may be hours away, and the process is frozen
	// between invocations.
	client := &http.Client{}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/register", bytes.NewReader([]byte(`{"events":["SHUTDOWN"]}`))) //nolint:gosec // Lambda's own Extensions API, at the address Lambda gives
	if err != nil {
		return err
	}
	req.Header.Set("Lambda-Extension-Name", name)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req) //nolint:gosec // Lambda's own Extensions API, at the address Lambda gives
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("register: %s", resp.Status)
	}
	ext := resp.Header.Get("Lambda-Extension-Identifier")
	if ext == "" {
		return errors.New("register: no Lambda-Extension-Identifier")
	}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/event/next", nil) //nolint:gosec // Lambda's own Extensions API, at the address Lambda gives
		if err != nil {
			return err
		}
		req.Header.Set("Lambda-Extension-Identifier", ext)
		resp, err := client.Do(req) //nolint:gosec // Lambda's own Extensions API, at the address Lambda gives
		if err != nil {
			return fmt.Errorf("next: %w", err)
		}
		var event struct {
			EventType string `json:"eventType"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&event)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("next: %s", resp.Status)
		}
		if err != nil {
			return fmt.Errorf("next: the event: %w", err)
		}
		if event.EventType == "SHUTDOWN" {
			stop()
			return nil
		}
	}
}
