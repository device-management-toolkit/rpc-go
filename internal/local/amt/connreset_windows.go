//go:build windows

/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// IsConnectionReset reports whether err is a connection dropped by the peer:
// a reset, or an abort, which is what Winsock reports when the peer closes
// before reading what was sent. Winsock uses its own codes (WSAECONNRESET,
// WSAECONNABORTED), which errors.Is does not match against the portable
// syscall constants on Windows, so both forms are checked.
func IsConnectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.WSAECONNRESET) ||
		errors.Is(err, syscall.WSAECONNABORTED)
}

// isConnectionRefused reports whether err is a refused connection, which is
// what a dial gets when nothing listens on the port.
func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windows.WSAECONNREFUSED)
}
