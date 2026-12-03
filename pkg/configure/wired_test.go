/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package configure

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewWiredCmd_CopiesIPv6Options(t *testing.T) {
	enable := true

	cmd := newWiredCmd(WiredOptions{IPv6Enabled: &enable, IPv6UnsupportedWarnOnly: true})

	if assert.NotNil(t, cmd.IPv6Enabled) {
		assert.True(t, *cmd.IPv6Enabled)
	}

	assert.True(t, cmd.IPv6UnsupportedWarnOnly)
}

func TestConfigureWired_IPv6OnlyReachesAMT(t *testing.T) {
	enable := true

	requireReachedAMT(t, ConfigureWired(WiredOptions{IPv6Enabled: &enable}))
}
