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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	cnitypes "github.com/containernetworking/cni/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writePlugin writes an executable shell script with the given body into dir.
func writePlugin(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return path
}

func newTestExec() *pluginExec {
	return newPluginExec(nil)
}

func TestFindInPathMissing(t *testing.T) {
	dir := t.TempDir()
	e := newTestExec()

	_, err := e.FindInPath("does-not-exist", []string{dir})
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok, "expected *PluginError, got %T: %v", err, err)
	assert.Equal(t, ErrorPhasePluginMissing, pe.Phase)
	assert.Equal(t, "does-not-exist", pe.Plugin)
	assert.True(t, IsPluginMissing(err))
	assert.False(t, IsPluginTimeout(err))
	// The underlying lookup text is preserved for diagnostics.
	assert.Contains(t, err.Error(), "failed to find plugin")
}

func TestFindInPathFound(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "my-plugin", "true")
	e := newTestExec()

	path, err := e.FindInPath("my-plugin", []string{dir})
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "my-plugin"), path)
}

func TestExecPluginSuccess(t *testing.T) {
	dir := t.TempDir()
	// Emit a minimal, decodable CNI 1.0.0 result on stdout.
	pluginPath := writePlugin(t, dir, "good-plugin", `printf '{"cniVersion":"1.0.0"}'`)
	e := newTestExec()

	out, err := e.ExecPlugin(context.Background(), pluginPath, []byte("{}"), nil)
	require.NoError(t, err)
	assert.JSONEq(t, `{"cniVersion":"1.0.0"}`, string(out))
}

func TestExecPluginStartupFailure(t *testing.T) {
	dir := t.TempDir()
	// Non-executable file: the binary is found but cannot start.
	pluginPath := filepath.Join(dir, "noexec-plugin")
	require.NoError(t, os.WriteFile(pluginPath, []byte("not really executable"), 0o644))
	e := newTestExec()

	_, err := e.ExecPlugin(context.Background(), pluginPath, nil, nil)
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, pe.Phase)
	assert.True(t, IsPluginStartup(err))
	assert.False(t, IsPluginMissing(err))
	// Original exec error text preserved.
	assert.Contains(t, strings.ToLower(err.Error()), "permission denied")
}

func TestExecPluginStartupFailureWithStderr(t *testing.T) {
	dir := t.TempDir()
	pluginPath := writePlugin(t, dir, "stderr-plugin", `echo "boom detail" >&2; exit 1`)
	e := newTestExec()

	_, err := e.ExecPlugin(context.Background(), pluginPath, nil, nil)
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, pe.Phase)
	assert.Equal(t, "boom detail\n", pe.Stderr)
	// RawExec-compatible wording so legacy string matching keeps working.
	assert.Contains(t, err.Error(), `netplugin failed: "boom detail`)
}

func TestExecPluginProtocolCNIError(t *testing.T) {
	dir := t.TempDir()
	// Plugin exits non-zero but emits a well-formed CNI error payload.
	pluginPath := writePlugin(t, dir, "cni-error-plugin",
		`printf '{"code":7,"msg":"boom from plugin","details":"extra"}'; exit 1`)
	e := newTestExec()

	_, err := e.ExecPlugin(context.Background(), pluginPath, nil, nil)
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseProtocol, pe.Phase)
	assert.True(t, IsPluginProtocol(err))

	var cniErr *cnitypes.Error
	require.True(t, errors.As(err, &cniErr), "underlying CNI error should remain inspectable")
	assert.Equal(t, uint(7), cniErr.Code)
	assert.Equal(t, "boom from plugin", cniErr.Msg)
	assert.Contains(t, err.Error(), "boom from plugin")
}

func TestExecPluginProtocolGarbage(t *testing.T) {
	dir := t.TempDir()
	// Exits non-zero with non-JSON stdout: the binary ran but broke protocol.
	pluginPath := writePlugin(t, dir, "garbage-plugin", `printf 'this is not json'; exit 1`)
	e := newTestExec()

	_, err := e.ExecPlugin(context.Background(), pluginPath, nil, nil)
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseProtocol, pe.Phase)
	assert.Contains(t, err.Error(), "error parsing its diagnostic message")
}

func TestExecPluginTimeoutKillsProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions use unix shell semantics")
	}
	dir := t.TempDir()

	// The plugin spawns a sleeping child and writes its own pid and the child's
	// pid to a marker file. If the whole group is killed, both are gone.
	marker := filepath.Join(dir, "pids")
	body := fmt.Sprintf(`echo "$$" > %s; sh -c 'sleep 30 & echo $! >> %s; wait'`, marker, marker)
	pluginPath := writePlugin(t, dir, "slow-plugin", body)
	e := newTestExec()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := e.ExecPlugin(ctx, pluginPath, nil, nil)
	elapsed := time.Since(start)

	require.Error(t, err)
	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseTimeout, pe.Phase)
	assert.True(t, IsPluginTimeout(err))
	assert.True(t, errors.Is(err, context.DeadlineExceeded))
	// Must return promptly after the deadline, not after the 30s sleep.
	assert.Less(t, elapsed, 5*time.Second)

	// Wait for output drain / process reaping, then assert no survivors.
	require.Eventually(t, func() bool {
		data, readErr := os.ReadFile(marker)
		if readErr != nil {
			return false
		}
		pids := strings.Fields(strings.TrimSpace(string(data)))
		if len(pids) != 2 {
			return false
		}
		for _, pid := range pids {
			if processAlive(pid) {
				return false
			}
		}
		return true
	}, 3*time.Second, 20*time.Millisecond, "plugin process group must be fully reaped")
}

func TestExecPluginCancellationSharesTimeoutTerminal(t *testing.T) {
	dir := t.TempDir()
	pluginPath := writePlugin(t, dir, "cancel-plugin", "sleep 30")
	e := newTestExec()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	_, err := e.ExecPlugin(ctx, pluginPath, nil, nil)
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	// Cancellation maps to the same terminal phase/state as a timeout.
	assert.Equal(t, ErrorPhaseTimeout, pe.Phase)
	assert.True(t, IsPluginTimeout(err))
	assert.True(t, errors.Is(err, context.Canceled))
}

func TestExecPluginTimeoutReportsOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions use unix shell semantics")
	}
	dir := t.TempDir()
	pluginPath := writePlugin(t, dir, "once-plugin", "sleep 30")
	e := newTestExec()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	errs := make(chan error, 4)
	// Several concurrent observers of the same invocation must each see exactly
	// one phase-tagged error, never a duplicate or unclassified fallback.
	for i := 0; i < 3; i++ {
		go func() {
			_, err := e.ExecPlugin(ctx, pluginPath, nil, nil)
			errs <- err
		}()
	}
	for i := 0; i < 3; i++ {
		select {
		case err := <-errs:
			pe, ok := AsPluginError(err)
			require.True(t, ok)
			assert.Equal(t, ErrorPhaseTimeout, pe.Phase)
			assert.Equal(t, 1, strings.Count(err.Error(), string(ErrorPhaseTimeout)))
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for plugin error")
		}
	}
}

func TestAnnotatePluginErrorAnnotatesClassifiedError(t *testing.T) {
	raw := &PluginError{Phase: ErrorPhaseStartup, Err: errors.New("boom")}
	err := annotatePluginError(raw, []string{"bridge"}, "ADD")

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, pe.Phase)
	assert.Equal(t, "bridge", pe.Plugin)
	assert.Equal(t, "ADD", pe.Command)
	// Same pointer: annotated in place, no double wrapping.
	assert.Same(t, raw, pe)
	assert.True(t, IsPluginStartup(err))
}

func TestAnnotatePluginErrorLeavesNonPluginErrorsUntouched(t *testing.T) {
	// Input-validation/cache failures are not plugin failures and must keep
	// their original error rather than being forced into a plugin phase.
	raw := errors.New("unexpected decode failure")
	err := annotatePluginError(raw, []string{"portmap"}, "ADD")

	assert.Same(t, raw, err)
	_, ok := AsPluginError(err)
	assert.False(t, ok)
	assert.EqualError(t, err, "unexpected decode failure")

	assert.Nil(t, annotatePluginError(nil, nil, "ADD"))
}

func TestPluginErrorPhaseOf(t *testing.T) {
	phase, ok := PluginErrorPhaseOf(&PluginError{Phase: ErrorPhasePluginMissing})
	assert.True(t, ok)
	assert.Equal(t, ErrorPhasePluginMissing, phase)

	_, ok = PluginErrorPhaseOf(errors.New("plain"))
	assert.False(t, ok)

	if pe, ok := AsPluginError(nil); ok {
		assert.Nil(t, pe)
	} else {
		assert.False(t, ok)
	}
}
