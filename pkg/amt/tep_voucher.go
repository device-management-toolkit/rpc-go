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

// TEPVoucher returns the context of CSME's TEP ownership voucher for feature,
// or nil when CSME holds none for it: CSME older than 18 (or amtVersion, the
// "AMT" version string, does not parse), no TEP firmware capability, no
// voucher, or a voucher that is only requested, for which CSME has no owner
// credential yet. An error means the firmware capabilities or the voucher
// could not be read. Devices older than CSME 18 make no HECI calls.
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
	if errors.Is(err, upid.ErrTEPInvalidVoucher) {
		// CSME answers TEP_INVALID_VOUCHER when no voucher is installed for the feature.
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
