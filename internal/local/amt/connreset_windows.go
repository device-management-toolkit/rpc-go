//go:build windows

/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"errors"
	"syscall"
)

// IsConnectionReset reports whether err is a connection reset by the peer.
// Winsock reports a reset as WSAECONNRESET, which errors.Is does not match
// against syscall.ECONNRESET on Windows, so both are checked.
func IsConnectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.WSAECONNRESET)
}
