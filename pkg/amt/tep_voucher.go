/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/device-management-toolkit/rpc-go/v2/pkg/mkhi"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
)

func TEPVoucher(amtCommand Interface, amtVersion string, feature upid.TEPFeature) (*upid.TEPOwnershipContext, error) {
	major, err := strconv.Atoi(strings.SplitN(amtVersion, ".", 2)[0])
	if err != nil || major < mkhi.MinTEPCSMEMajor {
		return nil, nil
	}

	caps, err := amtCommand.GetFWCapabilities()
	if err != nil {
		return nil, fmt.Errorf("could not read firmware capabilities: %w", err)
	}

	if !mkhi.TEPSupported(major, caps) {
		return nil, nil
	}

	state, err := amtCommand.TEPGetVoucherStateByFeature(feature)
	// CSME reports a missing voucher as an invalid one.
	if errors.Is(err, upid.ErrTEPInvalidVoucher) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("could not read the %s voucher state: %w", feature, err)
	}

	status := state.Context.OwnershipStatus
	if status == upid.TEPOwnershipNotSet || status == upid.TEPOwnershipRequested {
		return nil, nil
	}

	return &state.Context, nil
}
