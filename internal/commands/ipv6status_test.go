/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"errors"
	"fmt"
	"testing"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	localamt "github.com/device-management-toolkit/rpc-go/v2/internal/local/amt"
	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReadWiredIPv6Status_Unsupported(t *testing.T) {
	m := mock.NewMockWSMANer(gomock.NewController(t))
	m.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{}, fmt.Errorf("wrapped: %w", localamt.ErrIPv6NotSupported))

	status, err := ReadWiredIPv6Status(m)
	require.NoError(t, err)
	assert.Equal(t, WiredIPv6Status{Supported: false}, status)
}

func TestReadWiredIPv6Status_AssociationError(t *testing.T) {
	boom := errors.New("boom")

	m := mock.NewMockWSMANer(gomock.NewController(t))
	m.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, boom)

	_, err := ReadWiredIPv6Status(m)
	require.ErrorIs(t, err, boom)
}

func TestReadWiredIPv6Status_Disabled(t *testing.T) {
	// No GetWiredIPv6Settings expectation: gomock fails the test if it is called.
	m := mock.NewMockWSMANer(gomock.NewController(t))
	m.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{IsCurrent: elementsettingdata.IsCurrentNotCurrent}, nil)

	status, err := ReadWiredIPv6Status(m)
	require.NoError(t, err)
	assert.Equal(t, WiredIPv6Status{Supported: true, Enabled: false}, status)
}

func TestReadWiredIPv6Status_EnabledWithAddresses(t *testing.T) {
	m := mock.NewMockWSMANer(gomock.NewController(t))
	m.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{IsCurrent: elementsettingdata.IsCurrentCurrent}, nil)
	m.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{
		InstanceID:         ipv6portsettings.WiredInstanceID,
		CurrentAddressInfo: []string{"fe80::1,0,1", "2001:db8::5,1,1", "::,0,0"},
	}, nil)

	status, err := ReadWiredIPv6Status(m)
	require.NoError(t, err)
	assert.Equal(t, WiredIPv6Status{
		Supported: true,
		Enabled:   true,
		Addresses: []ipv6portsettings.AddressInfo{
			{Address: "fe80::1", Type: ipv6portsettings.AddressTypeLinkLocal, State: ipv6portsettings.AddressStateValid},
			{Address: "2001:db8::5", Type: ipv6portsettings.AddressTypeRouterAdvertised, State: ipv6portsettings.AddressStateValid},
		},
	}, status)
}

// Addresses are informational: a failed settings read still reports IPv6 enabled.
func TestReadWiredIPv6Status_SettingsError(t *testing.T) {
	m := mock.NewMockWSMANer(gomock.NewController(t))
	m.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{IsCurrent: elementsettingdata.IsCurrentCurrent}, nil)
	m.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{}, errors.New("boom"))

	status, err := ReadWiredIPv6Status(m)
	require.NoError(t, err)
	assert.Equal(t, WiredIPv6Status{Supported: true, Enabled: true}, status)
}
