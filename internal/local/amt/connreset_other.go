//go:build !windows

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
func IsConnectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
