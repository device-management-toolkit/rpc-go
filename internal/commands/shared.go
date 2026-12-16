/*********************************************************************
 * Copyright (c) Intel Corporation 2025
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package commands

import (
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/charmbracelet/lipgloss"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/muesli/termenv"
	log "github.com/sirupsen/logrus"
	"golang.org/x/term"
)

const credentialWarningMessage = "SECURITY WARNING: Credentials passed via CLI flags can be seen by other users viewing running commands on this system. Use environment variables instead; see --help for variable names."

var credentialWarningStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("220"))

// isTerminalWriter reports whether w is an interactive terminal. It is a variable so tests can override it.
var isTerminalWriter = func(w io.Writer) bool {
	f, ok := w.(*os.File)

	return ok && term.IsTerminal(int(f.Fd()))
}

// Context holds shared dependencies injected into commands
type Context struct {
	AMTCommand     amt.Interface
	ControlMode    int
	LogLevel       string
	JsonOutput     bool
	TableOutput    bool
	RenderWarnings bool
	NoColor        bool
	Verbose        bool
	SkipCertCheck  bool
	// SkipAMTCertCheck controls whether to skip TLS verification when connecting to AMT/LMS over TLS
	// This is distinct from SkipCertCheck which applies to remote RPS HTTPS/WSS connections.
	SkipAMTCertCheck bool
	TLSConfig        *tls.Config
	TenantID         string
	AMTPassword      string // Centralized AMT admin password (from global flag/env or interactive prompt)
	ServerAuthFlags
	AuthNotRequired bool
}

// CredentialCLI describes a sensitive value and its CLI flag aliases.
type CredentialCLI struct {
	Value    string
	FlagName []string
}

var (
	parsedCLIArgsMu sync.RWMutex
	parsedCLIArgs   []string
)

// SetParsedCLIArgs records the args that Kong parsed, excluding the program name.
func SetParsedCLIArgs(args []string) func() {
	parsedCLIArgsMu.Lock()
	defer parsedCLIArgsMu.Unlock()

	previous := parsedCLIArgs

	parsedCLIArgs = append([]string(nil), args...)

	return func() {
		parsedCLIArgsMu.Lock()
		defer parsedCLIArgsMu.Unlock()

		parsedCLIArgs = previous
	}
}

var (
	credentialWarningMu    sync.Mutex
	credentialWarningBatch bool
	batchedCredentials     []CredentialCLI
)

// BeginCredentialWarningBatch causes subsequent WarnIfCredentialsOnCLI calls to buffer
// their credentials instead of warning immediately, so that all credentials detected
// while parsing a single command (across Globals, ServerAuthFlags, and any subcommand
// flags) are reported in one warning line. Call EndCredentialWarningBatch to
// flush the buffer and resume immediate warnings.
func BeginCredentialWarningBatch() {
	credentialWarningMu.Lock()
	defer credentialWarningMu.Unlock()

	credentialWarningBatch = true
	batchedCredentials = nil
}

// EndCredentialWarningBatch flushes any credentials buffered since BeginCredentialWarningBatch
// as a single warning line, then stops batching.
func EndCredentialWarningBatch() {
	credentialWarningMu.Lock()
	credentialWarningBatch = false
	pending := batchedCredentials
	batchedCredentials = nil
	credentialWarningMu.Unlock()

	if len(pending) > 0 {
		emitCredentialWarning(pending...)
	}
}

// WarnIfCredentialsOnCLI prints one warning for all non-empty credentials passed
// via command-line flags. When called
// between BeginCredentialWarningBatch/EndCredentialWarningBatch, the credentials
// are buffered and reported together instead of warning immediately.
func WarnIfCredentialsOnCLI(credentials ...CredentialCLI) {
	credentialWarningMu.Lock()
	if credentialWarningBatch {
		batchedCredentials = append(batchedCredentials, credentials...)
		credentialWarningMu.Unlock()

		return
	}
	credentialWarningMu.Unlock()

	emitCredentialWarning(credentials...)
}

// emitCredentialWarning does the actual flag matching and warning for a batch of credentials.
func emitCredentialWarning(credentials ...CredentialCLI) {
	for _, credential := range credentials {
		if strings.TrimSpace(credential.Value) == "" {
			continue
		}

		for _, name := range credential.FlagName {
			flag := name
			if !strings.HasPrefix(flag, "-") {
				if len(name) == 1 {
					flag = "-" + name
				} else {
					flag = "--" + name
				}
			}

			if flagHasValueOnCLI(flag) {
				logCredentialWarning()

				return
			}
		}
	}
}

// logCredentialWarning prints the credential warning in yellow when logging plain
// text to a color-capable terminal. Otherwise (JSON output, --no-color, or
// redirected output) it falls back to a regular structured warning log line.
func logCredentialWarning() {
	logger := log.StandardLogger()
	if !logger.IsLevelEnabled(log.WarnLevel) {
		return
	}

	_, isText := logger.Formatter.(*log.TextFormatter)
	if !isText || lipgloss.ColorProfile() == termenv.Ascii || !isTerminalWriter(logger.Out) {
		log.Warn(credentialWarningMessage)

		return
	}

	fmt.Fprintln(logger.Out, credentialWarningStyle.Render(credentialWarningMessage))
}

// flagHasValueOnCLI reports whether flag was explicitly passed with a non-empty value.
func flagHasValueOnCLI(flag string) bool {
	parsedCLIArgsMu.RLock()

	args := append([]string(nil), parsedCLIArgs...)

	parsedCLIArgsMu.RUnlock()

	for index, arg := range args {
		if strings.HasPrefix(arg, flag+"=") {
			return strings.TrimSpace(strings.TrimPrefix(arg, flag+"=")) != ""
		}

		if arg == flag {
			return index+1 < len(args) && strings.TrimSpace(args[index+1]) != ""
		}

		// Support short flags with an attached value, e.g. -kVALUE
		if len(flag) == 2 && strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.HasPrefix(arg, flag) {
			value := strings.TrimPrefix(arg, flag)

			return strings.TrimSpace(strings.TrimPrefix(value, "=")) != ""
		}
	}

	return false
}
