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
	"errors"
)

var (
	ErrCNINotInitialized = errors.New("cni plugin not initialized")
	ErrInvalidConfig     = errors.New("invalid cni config")
	ErrNotFound          = errors.New("not found")
	ErrRead              = errors.New("failed to read config file")
	ErrInvalidResult     = errors.New("invalid result")
	ErrLoad              = errors.New("failed to load cni config")
)

// IsCNINotInitialized returns true if the error is due to cni config not being initialized
func IsCNINotInitialized(err error) bool {
	return errors.Is(err, ErrCNINotInitialized)
}

// IsInvalidConfig returns true if the error is invalid cni config
func IsInvalidConfig(err error) bool {
	return errors.Is(err, ErrInvalidConfig)
}

// IsNotFound returns true if the error is due to a missing config or result
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}

// IsReadFailure return true if the error is a config read failure
func IsReadFailure(err error) bool {
	return errors.Is(err, ErrRead)
}

// IsInvalidResult return true if the error is due to invalid cni result
func IsInvalidResult(err error) bool {
	return errors.Is(err, ErrInvalidResult)
}

// PluginErrorPhase identifies the stage at which a CNI plugin invocation failed.
// Every failure produced while running a plugin is attributed to exactly one
// phase, so that callers can distinguish an absent binary from a plugin that
// started but misbehaved, and from one that simply ran past its deadline.
type PluginErrorPhase string

const (
	// ErrorPhasePluginMissing means the plugin executable could not be located
	// in any configured plugin directory.
	ErrorPhasePluginMissing PluginErrorPhase = "plugin-missing"
	// ErrorPhaseStartup means the plugin binary was found but could not be
	// started, or exited before producing a valid CNI protocol message
	// (permission denied, bad interpreter, crash on startup, ...).
	ErrorPhaseStartup PluginErrorPhase = "startup"
	// ErrorPhaseProtocol means the plugin ran to completion but its output did
	// not conform to the CNI protocol: malformed JSON, an unsupported
	// cniVersion, an unparseable result, or a CNI error payload.
	ErrorPhaseProtocol PluginErrorPhase = "protocol"
	// ErrorPhaseTimeout means the plugin did not finish before the request
	// context deadline expired or the request was cancelled. The plugin
	// process is terminated before this error is returned.
	ErrorPhaseTimeout PluginErrorPhase = "timeout"
)

// Sentinel errors marking each plugin execution phase. They are wrapped by
// PluginError so errors.Is can match a phase without parsing error text.
var (
	// ErrPluginMissing is returned when a plugin binary cannot be found.
	ErrPluginMissing = errors.New("cni plugin executable missing")
	// ErrPluginStartup is returned when a plugin binary fails to start or
	// exits without producing a valid CNI protocol response.
	ErrPluginStartup = errors.New("cni plugin startup failed")
	// ErrPluginProtocol is returned when a plugin runs but its output cannot
	// be decoded according to the CNI protocol, or it returns a CNI error.
	ErrPluginProtocol = errors.New("cni plugin protocol error")
	// ErrPluginTimeout is returned when a plugin invocation exceeds the
	// context deadline or is cancelled. Cancellation and timeout share this
	// terminal state so a single error is reported for both.
	ErrPluginTimeout = errors.New("cni plugin execution timed out")
)

// PluginError is the observable result of a failed CNI plugin invocation. It
// records the phase at which the failure happened together with the plugin and
// command involved, while preserving the underlying error text and any output
// the plugin produced for diagnostics.
type PluginError struct {
	// Phase is the execution phase the failure is attributed to.
	Phase PluginErrorPhase
	// Plugin is the plugin type taken from the network configuration.
	Plugin string
	// Command is the CNI command that was being executed (ADD, DEL, ...).
	Command string
	// Stderr holds the plugin's stderr output when available.
	Stderr string
	// Err is the underlying error carrying the original diagnostic text.
	Err error
}

// phaseSentinel maps an execution phase to its sentinel error.
func phaseSentinel(phase PluginErrorPhase) error {
	switch phase {
	case ErrorPhasePluginMissing:
		return ErrPluginMissing
	case ErrorPhaseStartup:
		return ErrPluginStartup
	case ErrorPhaseProtocol:
		return ErrPluginProtocol
	case ErrorPhaseTimeout:
		return ErrPluginTimeout
	default:
		return ErrPluginStartup
	}
}

// Error renders a stable, phase-prefixed message followed by the original
// error text. Existing callers matching on substrings of the underlying error
// keep working because the original text is included verbatim.
func (e *PluginError) Error() string {
	msg := "cni plugin " + string(e.Phase)
	if e.Plugin != "" {
		msg += " " + e.Plugin
	}
	if e.Command != "" {
		msg += " (" + e.Command + ")"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	return msg
}

// Unwrap exposes both the phase sentinel and the underlying error, so
// errors.Is works against either.
func (e *PluginError) Unwrap() []error {
	return []error{phaseSentinel(e.Phase), e.Err}
}

// IsPluginMissing reports whether err is a plugin failure at the
// plugin-missing phase.
func IsPluginMissing(err error) bool {
	return errors.Is(err, ErrPluginMissing)
}

// IsPluginStartup reports whether err is a plugin failure at the startup
// phase.
func IsPluginStartup(err error) bool {
	return errors.Is(err, ErrPluginStartup)
}

// IsPluginProtocol reports whether err is a plugin failure at the protocol
// phase.
func IsPluginProtocol(err error) bool {
	return errors.Is(err, ErrPluginProtocol)
}

// IsPluginTimeout reports whether err is a plugin failure caused by a
// deadline or cancellation. Both conditions map to the same terminal state.
func IsPluginTimeout(err error) bool {
	return errors.Is(err, ErrPluginTimeout)
}

// PluginErrorPhaseOf returns the phase the plugin failure is attributed to and
// true when err wraps a PluginError. Otherwise it returns "" and false.
func PluginErrorPhaseOf(err error) (PluginErrorPhase, bool) {
	var pe *PluginError
	if errors.As(err, &pe) {
		return pe.Phase, true
	}
	return "", false
}

// AsPluginError returns the wrapped *PluginError when err is a plugin failure,
// giving callers access to the plugin name, command, stderr and underlying
// error for diagnostics.
func AsPluginError(err error) (*PluginError, bool) {
	var pe *PluginError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}
