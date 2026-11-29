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
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLibcniWithPlugin builds a libcni instance whose sole network invokes the
// plugin binary of the given name located in pluginDir.
func newLibcniWithPlugin(t *testing.T, pluginDir, pluginName string) *libcni {
	t.Helper()
	l := defaultCNIConfig()
	l.pluginDirs = []string{pluginDir}
	l.cniConfig = newCNIConfigForTest(pluginDir)
	conf := []byte(`{
		"cniVersion": "1.0.0",
		"name": "test-net",
		"type": "` + pluginName + `"
	}`)
	require.NoError(t, l.Load(WithConf(conf)))
	return l
}

// cniResultScript is a minimal valid CNI 1.0.0 ADD result emitted by plugins.
const cniResultScript = `printf '{"cniVersion":"1.0.0","interfaces":[{"name":"eth0"}],"ips":[{"interface":0,"address":"10.0.0.2/24"}]}'`

func TestSetupPluginMissingPhase(t *testing.T) {
	pluginDir := t.TempDir()
	// Config references a plugin that does not exist on disk.
	l := newLibcniWithPlugin(t, pluginDir, "ghost-plugin")

	_, err := l.Setup(context.Background(), "container-missing", "")
	require.Error(t, err)

	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok, "expected classified plugin error, got %v", err)
	assert.Equal(t, ErrorPhasePluginMissing, phase)
	assert.True(t, IsPluginMissing(err))

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, "ghost-plugin", pe.Plugin)
	assert.Equal(t, "ADD", pe.Command)
	// Underlying lookup text retained.
	assert.Contains(t, err.Error(), "failed to find plugin")
}

func TestSetupStartupPhase(t *testing.T) {
	pluginDir := t.TempDir()
	writePlugin(t, pluginDir, "crash-plugin", `echo "cannot initialize" >&2; exit 1`)
	l := newLibcniWithPlugin(t, pluginDir, "crash-plugin")

	_, err := l.Setup(context.Background(), "container-startup", "")
	require.Error(t, err)

	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, phase)
	assert.True(t, IsPluginStartup(err))

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, "crash-plugin", pe.Plugin)
	assert.Equal(t, "ADD", pe.Command)
	assert.Contains(t, pe.Stderr, "cannot initialize")
	// Legacy RawExec wording remains present for existing callers.
	assert.Contains(t, err.Error(), "netplugin failed")
}

func TestSetupProtocolPhase(t *testing.T) {
	pluginDir := t.TempDir()
	// Well-formed CNI error payload means the plugin ran but failed protocol.
	writePlugin(t, pluginDir, "proto-plugin",
		`printf '{"code":11,"msg":"address exhausted"}'; exit 1`)
	l := newLibcniWithPlugin(t, pluginDir, "proto-plugin")

	_, err := l.Setup(context.Background(), "container-proto", "")
	require.Error(t, err)

	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseProtocol, phase)
	assert.True(t, IsPluginProtocol(err))
	assert.Contains(t, err.Error(), "address exhausted")
}

func TestSetupTimeoutPhaseAndCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group assertions use unix shell semantics")
	}
	pluginDir := t.TempDir()
	marker := filepath.Join(pluginDir, "sleeping.pid")
	// Spawn a detached-ish sleeping child inside the same process group, then
	// block forever. Both must be reaped on timeout.
	body := `( sleep 30 & echo $! > ` + marker + ` ); wait`
	writePlugin(t, pluginDir, "hang-plugin", body)
	l := newLibcniWithPlugin(t, pluginDir, "hang-plugin")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := l.Setup(ctx, "container-timeout", "")
	elapsed := time.Since(start)

	require.Error(t, err)
	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseTimeout, phase)
	assert.True(t, IsPluginTimeout(err))
	assert.True(t, errors.Is(err, context.DeadlineExceeded))
	assert.Less(t, elapsed, 5*time.Second, "Setup must return when the deadline fires")

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, "hang-plugin", pe.Plugin)
	assert.Equal(t, "ADD", pe.Command)

	require.Eventually(t, func() bool {
		data, readErr := os.ReadFile(marker)
		if readErr != nil {
			return false
		}
		return !processAlive(string(data))
	}, 3*time.Second, 20*time.Millisecond, "child process must not survive plugin timeout")
}

func TestSetupCancelSharesTimeoutPhase(t *testing.T) {
	pluginDir := t.TempDir()
	writePlugin(t, pluginDir, "hang-plugin", "sleep 30")
	l := newLibcniWithPlugin(t, pluginDir, "hang-plugin")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	_, err := l.Setup(ctx, "container-cancel", "")
	require.Error(t, err)
	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseTimeout, phase)
	assert.True(t, IsPluginTimeout(err))
	assert.True(t, errors.Is(err, context.Canceled))
}

func TestSetupSuccessRemainsCompatible(t *testing.T) {
	pluginDir := t.TempDir()
	// ADD returns a valid result; DEL and CHECK exit cleanly.
	writePlugin(t, pluginDir, "good-plugin", cniResultScript)
	l := newLibcniWithPlugin(t, pluginDir, "good-plugin")

	ctx := context.Background()
	result, err := l.Setup(ctx, "container-good", "")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Contains(t, result.Interfaces, "eth0")
	if ipcs := result.Interfaces["eth0"].IPConfigs; assert.Len(t, ipcs, 1) {
		assert.Equal(t, "10.0.0.2", ipcs[0].IP.String())
	}

	assert.NoError(t, l.Remove(ctx, "container-good", ""))
}

func TestRemoveDelCommandAnnotated(t *testing.T) {
	pluginDir := t.TempDir()
	writePlugin(t, pluginDir, "fail-del", `echo "del exploded" >&2; exit 1`)
	l := newLibcniWithPlugin(t, pluginDir, "fail-del")

	err := l.Remove(context.Background(), "container-del", "")
	require.Error(t, err)

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, pe.Phase)
	assert.Equal(t, "DEL", pe.Command)
	assert.Equal(t, "fail-del", pe.Plugin)
}

func TestRemoveNotFoundStringStillMatched(t *testing.T) {
	pluginDir := t.TempDir()
	// Emit the "not found" text that Remove historically tolerates for
	// already-deleted attachments. It must remain matchable through the new
	// error wrapping.
	writePlugin(t, pluginDir, "gone-plugin", `echo "network not found" >&2; exit 1`)
	l := newLibcniWithPlugin(t, pluginDir, "gone-plugin")

	err := l.Remove(context.Background(), "container-gone", "")
	assert.NoError(t, err, "Remove must keep tolerating not-found plugin errors")
}

func TestAsyncAttachFirstErrorOnly(t *testing.T) {
	// Two networks failing concurrently must surface one classified error;
	// attachNetworks keeps only the first error rather than duplicating.
	pluginDir := t.TempDir()
	writePlugin(t, pluginDir, "a-plugin", `echo "a failed" >&2; exit 1`)
	writePlugin(t, pluginDir, "b-plugin", `echo "b failed" >&2; exit 1`)

	l := defaultCNIConfig()
	l.pluginDirs = []string{pluginDir}
	l.cniConfig = newCNIConfigForTest(pluginDir)
	require.NoError(t, l.Load(
		WithConf([]byte(`{"cniVersion":"1.0.0","name":"a-net","type":"a-plugin"}`)),
		WithConfIndex([]byte(`{"cniVersion":"1.0.0","name":"b-net","type":"b-plugin"}`), 1),
	))

	_, err := l.Setup(context.Background(), "container-async", "")
	require.Error(t, err)
	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok)
	assert.Equal(t, ErrorPhaseStartup, phase)
	// Exactly one phase token in the surfaced error.
	assert.Equal(t, 1, countOccurrences(err.Error(), string(ErrorPhaseStartup)))
}

func TestConfListFailureSurvivesLibcniWrapping(t *testing.T) {
	// Two plugins in one conflist: the first succeeds, the second exits without
	// a protocol message. libcni wraps the failure with its own text, but the
	// phase must remain extractable and reported exactly once.
	pluginDir := t.TempDir()
	writePlugin(t, pluginDir, "first", cniResultScript)
	writePlugin(t, pluginDir, "second", `echo "second broke" >&2; exit 1`)

	l := defaultCNIConfig()
	l.pluginDirs = []string{pluginDir}
	l.cniConfig = newCNIConfigForTest(pluginDir)
	confList := []byte(`{
		"cniVersion": "1.0.0",
		"name": "chain-net",
		"plugins": [
			{"type": "first"},
			{"type": "second"}
		]
	}`)
	require.NoError(t, l.Load(WithConfListBytes(confList)))

	_, err := l.Setup(context.Background(), "container-chain", "")
	require.Error(t, err)

	phase, ok := PluginErrorPhaseOf(err)
	require.True(t, ok, "phase must remain extractable through libcni wrapping: %v", err)
	assert.Equal(t, ErrorPhaseStartup, phase)
	assert.True(t, IsPluginStartup(err))
	assert.False(t, IsPluginProtocol(err))

	pe, ok := AsPluginError(err)
	require.True(t, ok)
	// The network-list layer annotates with every plugin type in the chain.
	assert.Equal(t, "first,second", pe.Plugin)
	assert.Equal(t, "ADD", pe.Command)
	assert.Contains(t, pe.Stderr, "second broke")
	// One classified error, not a nested duplicate.
	assert.Equal(t, 1, countOccurrences(err.Error(), string(ErrorPhaseStartup)))
}

func countOccurrences(s, sub string) int {
	count := 0
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			count++
		}
	}
	return count
}
