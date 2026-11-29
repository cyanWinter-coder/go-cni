/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package cni

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	cniinvoke "github.com/containernetworking/cni/pkg/invoke"
	cnitypes "github.com/containernetworking/cni/pkg/types"
	"github.com/containernetworking/cni/pkg/version"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// pluginExec implements cniinvoke.Exec with explicit failure-phase
// classification and guaranteed process cleanup on timeout.
//
// Every error returned is a *PluginError attributed to one of the four
// execution phases (missing, startup, protocol, timeout), while the original
// error text and the plugin's stderr are preserved for diagnostics.
type pluginExec struct {
	// Stderr receives a copy of plugin stderr on successful invocations,
	// matching the behaviour of invoke.RawExec.
	Stderr io.Writer
	// PluginDecoder decodes the output of the VERSION command.
	PluginDecoder version.PluginDecoder
}

// newPluginExec builds the Exec used for every CNI plugin invocation.
func newPluginExec(stderr io.Writer) *pluginExec {
	return &pluginExec{
		Stderr:        stderr,
		PluginDecoder: version.PluginDecoder{},
	}
}

var _ cniinvoke.Exec = (*pluginExec)(nil)

// FindInPath locates the plugin executable. A lookup failure is the
// plugin-missing phase.
func (e *pluginExec) FindInPath(plugin string, paths []string) (string, error) {
	fullPath, err := cniinvoke.FindInPath(plugin, paths)
	if err != nil {
		return "", &PluginError{
			Phase:  ErrorPhasePluginMissing,
			Plugin: plugin,
			Err:    err,
		}
	}
	return fullPath, nil
}

// Decode decodes VERSION command output. Unparseable output is a protocol
// error.
func (e *pluginExec) Decode(jsonBytes []byte) (version.PluginInfo, error) {
	info, err := e.PluginDecoder.Decode(jsonBytes)
	if err != nil {
		return nil, &PluginError{
			Phase: ErrorPhaseProtocol,
			Err:   err,
		}
	}
	return info, nil
}

// ExecPlugin runs a single plugin invocation. It guarantees that:
//   - a deadline/cancellation terminates the whole plugin process group and
//     only the timeout terminal state is reported;
//   - stdout/stderr are fully drained before any error is returned, so no
//     plugin child process is left behind;
//   - the returned error always carries the failure phase.
func (e *pluginExec) ExecPlugin(ctx context.Context, pluginPath string, stdinData []byte, environ []string) ([]byte, error) {
	// Retry the command on "text file busy" errors, mirroring invoke.RawExec.
	// A fresh command is required for every attempt because an exec.Cmd cannot
	// be re-run after it has started.
	var (
		lastErr    error
		lastStderr string
	)
	for attempt := 0; attempt <= 5; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, timeoutError(err, "")
		}

		stdout := &bytes.Buffer{}
		stderr := &bytes.Buffer{}
		cmd := exec.Command(pluginPath)
		cmd.Env = injectTraceContext(ctx, environ)
		cmd.Stdin = bytes.NewBuffer(stdinData)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		setProcessGroup(cmd)

		runErr := e.runAndWait(ctx, cmd)

		// Deadline/cancellation wins regardless of how the process exited:
		// the process group has been killed and output drained at this point.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, timeoutError(ctxErr, stderr.String())
		}

		if runErr == nil {
			// Copy stderr to the caller's buffer in case the plugin printed to
			// both stdout and stderr. Ignore failures as stderr is informational.
			if e.Stderr != nil && stderr.Len() > 0 {
				_, _ = stderr.WriteTo(e.Stderr)
			}
			return stdout.Bytes(), nil
		}

		// The plugin binary may be replaced on disk; wait and retry.
		if strings.Contains(runErr.Error(), "text file busy") {
			lastErr = runErr
			lastStderr = stderr.String()
			select {
			case <-ctx.Done():
				return nil, timeoutError(ctx.Err(), lastStderr)
			case <-time.After(time.Second):
				continue
			}
		}

		return nil, e.classifyExit(runErr, stdout.Bytes(), stderr.Bytes())
	}

	// Exhausted retries; the process never got to speak the CNI protocol.
	return nil, &PluginError{
		Phase:  ErrorPhaseStartup,
		Stderr: lastStderr,
		Err:    lastErr,
	}
}

// runAndWait starts the command and waits for it to exit, killing the whole
// process group when the context is done. Wait only returns after the
// process and all output pipes are drained.
func (e *pluginExec) runAndWait(ctx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}

	// Done is closed once the context fires; the watcher below performs the
	// kill. Buffered so the goroutine never blocks even if the process exits
	// normally at the same time.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			killProcessGroup(cmd)
		case <-done:
		}
	}()

	return cmd.Wait()
}

// classifyExit maps a non-zero exit / start failure to the startup or
// protocol phase based on what the plugin managed to emit.
func (e *pluginExec) classifyExit(runErr error, stdout, stderr []byte) error {
	pluginErr := &PluginError{
		Stderr: string(stderr),
	}

	// A parseable CNI error payload, or any unparseable stdout, means the
	// binary did start and speak (or attempted to speak) the CNI protocol:
	// the failure belongs to the protocol phase.
	if len(stdout) > 0 {
		cniErr := &cnitypes.Error{}
		if err := json.Unmarshal(stdout, cniErr); err == nil {
			pluginErr.Phase = ErrorPhaseProtocol
			pluginErr.Err = cniErr
			return pluginErr
		}
		pluginErr.Phase = ErrorPhaseProtocol
		pluginErr.Err = fmt.Errorf("netplugin failed but error parsing its diagnostic message %q: %w", string(stdout), runErr)
		return pluginErr
	}

	// No stdout: the plugin never produced a protocol message. Preserve the
	// exact RawExec wording so existing string-based callers keep working.
	pluginErr.Phase = ErrorPhaseStartup
	if len(stderr) == 0 {
		pluginErr.Err = fmt.Errorf("netplugin failed with no error message: %w", runErr)
	} else {
		pluginErr.Err = fmt.Errorf("netplugin failed: %q: %w", string(stderr), runErr)
	}
	return pluginErr
}

// timeoutError builds the single terminal state shared by deadline expiry and
// request cancellation.
func timeoutError(ctxErr error, stderr string) *PluginError {
	return &PluginError{
		Phase:  ErrorPhaseTimeout,
		Stderr: stderr,
		Err:    ctxErr,
	}
}

// injectTraceContext adds OpenTelemetry trace context to the plugin
// environment, mirroring invoke.RawExec.
func injectTraceContext(ctx context.Context, environ []string) []string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return environ
	}

	ctx = trace.ContextWithRemoteSpanContext(ctx, sc)
	mc := propagation.MapCarrier{}
	(propagation.TraceContext{}).Inject(ctx, mc)

	if traceparent := mc.Get("traceparent"); traceparent != "" {
		environ = append(environ, "TRACEPARENT="+traceparent)
	}
	if tracestate := mc.Get("tracestate"); tracestate != "" {
		environ = append(environ, "TRACESTATE="+tracestate)
	}
	if envBaggage := baggage.FromContext(ctx).String(); envBaggage != "" {
		environ = append(environ, "BAGGAGE="+envBaggage)
	}
	return environ
}

// annotatePluginError enriches a classified plugin failure with the
// configured plugin name and the CNI command being executed. The phase is
// never rewritten: the error produced at the execution boundary keeps its
// original phase. Failures unrelated to a plugin invocation (input
// validation, cache writes, ...) are returned untouched so their semantics
// are not mistaken for a plugin phase.
func annotatePluginError(err error, pluginNames []string, command string) error {
	if err == nil {
		return nil
	}
	plugin := strings.Join(pluginNames, ",")

	var pe *PluginError
	if errors.As(err, &pe) {
		if pe.Plugin == "" {
			pe.Plugin = plugin
		}
		if pe.Command == "" {
			pe.Command = command
		}
		return pe
	}
	return err
}
