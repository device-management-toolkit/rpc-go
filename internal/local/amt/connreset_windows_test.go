//go:build windows

/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsConnectionResetOnWindows(t *testing.T) {
	// The shape a reset LMS dial has on Windows: a net.OpError wrapping
	// "wsarecv: An existing connection was forcibly closed by the remote host."
	winsockReset := &net.OpError{Op: "read", Net: "tcp", Err: fmt.Errorf("wsarecv: %w", syscall.WSAECONNRESET)}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"winsock reset", winsockReset, true},
		{"portable reset", syscall.ECONNRESET, true},
		{"refused is not a reset", syscall.ECONNREFUSED, false},
		{"other error", errors.New("boom"), false},
		{"nil", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsConnectionReset(tt.err))
		})
	}
}

func TestLmsUpButUnreadyOnWinsockReset(t *testing.T) {
	// LMS accepted the dial and then dropped it: it is up, so the caller must
	// wait for it and not fall back to HECI.
	err := &net.OpError{Op: "read", Net: "tcp", Err: fmt.Errorf("wsarecv: %w", syscall.WSAECONNRESET)}

	assert.True(t, lmsUpButUnready(err))
}
