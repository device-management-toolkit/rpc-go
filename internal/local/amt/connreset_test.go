/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsConnectionResetCoversAnAbort(t *testing.T) {
	aborted := &net.OpError{Op: "read", Net: "tcp", Err: fmt.Errorf("read: %w", syscall.ECONNABORTED)}

	assert.True(t, IsConnectionReset(aborted))
	assert.True(t, lmsUpButUnready(aborted))
	assert.False(t, IsConnectionReset(syscall.ECONNREFUSED))
}

func TestIsConnectionRefused(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: fmt.Errorf("connect: %w", syscall.ECONNREFUSED)}

	assert.True(t, isConnectionRefused(refused))
	assert.False(t, isConnectionRefused(syscall.ECONNRESET))
	assert.False(t, isConnectionRefused(errors.New("boom")))
	assert.False(t, isConnectionRefused(nil))
}

func TestLogHECIFallbackLevel(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want logrus.Level
	}{
		{"refused stays at debug", syscall.ECONNREFUSED, logrus.DebugLevel},
		{"tls alert is a warning", errors.New("remote error: tls: handshake failure"), logrus.WarnLevel},
	}

	oldLevel := logrus.GetLevel()

	t.Cleanup(func() { logrus.SetLevel(oldLevel) })

	logrus.SetLevel(logrus.DebugLevel)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook := logtest.NewGlobal()

			t.Cleanup(hook.Reset)

			logHECIFallback("LMS dial error", tt.err)

			require.Len(t, hook.AllEntries(), 1)
			assert.Equal(t, tt.want, hook.LastEntry().Level)
			assert.Contains(t, hook.LastEntry().Message, tt.err.Error())
		})
	}
}

func TestIsConnectionRefusedOnARealDial(t *testing.T) {
	// Take a free port and close it, so the dial is refused by the OS itself.
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)

	addr := listener.Addr().String()

	require.NoError(t, listener.Close())

	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp4", addr)
	if conn != nil {
		_ = conn.Close()
	}

	require.Error(t, err)
	assert.True(t, isConnectionRefused(err), "got %v", err)
	assert.False(t, lmsUpButUnready(err))
}
