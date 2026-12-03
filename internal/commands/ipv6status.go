/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"errors"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	"github.com/device-management-toolkit/rpc-go/v2/internal/interfaces"
	localamt "github.com/device-management-toolkit/rpc-go/v2/internal/local/amt"
	log "github.com/sirupsen/logrus"
)

// WiredIPv6Status is the IPv6 state of the wired AMT interface.
type WiredIPv6Status struct {
	Supported bool                           `json:"supported"`
	Enabled   bool                           `json:"enabled"`
	Addresses []ipv6portsettings.AddressInfo `json:"addresses,omitempty"`
}

// ReadWiredIPv6Status reads whether wired IPv6 is supported and enabled and,
// when enabled, the addresses AMT currently holds. An AMT without a wired IPv6
// association reports Supported false and no error. The addresses are
// informational: if they cannot be read, IPv6 is still reported enabled, with
// no addresses and no error.
func ReadWiredIPv6Status(w interfaces.WSMANer) (WiredIPv6Status, error) {
	association, err := w.GetWiredIPv6Association()
	if errors.Is(err, localamt.ErrIPv6NotSupported) {
		return WiredIPv6Status{Supported: false}, nil
	}

	if err != nil {
		return WiredIPv6Status{}, err
	}

	status := WiredIPv6Status{
		Supported: true,
		Enabled:   association.IsCurrent == elementsettingdata.IsCurrentCurrent,
	}

	if !status.Enabled {
		return status, nil
	}

	settings, err := w.GetWiredIPv6Settings()
	if err != nil {
		log.Debug("Failed to read AMT wired IPv6 addresses: ", err)

		return status, nil
	}

	status.Addresses = ipv6portsettings.ParseAddressInfo(settings.CurrentAddressInfo)

	return status, nil
}
