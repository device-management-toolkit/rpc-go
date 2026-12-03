/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"bytes"
	"encoding/json"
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

const linkLocalAddr = "fe80::1"

// expectWiredIPv6Enabled makes mockWSMAN report wired IPv6 enabled with one
// link-local address.
func expectWiredIPv6Enabled(mockWSMAN *mock.MockWSMANer) {
	mockWSMAN.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{IsCurrent: elementsettingdata.IsCurrentCurrent}, nil)
	mockWSMAN.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{
		InstanceID:         ipv6portsettings.WiredInstanceID,
		CurrentAddressInfo: []string{linkLocalAddr + ",0,1"},
	}, nil)
}

func enabledIPv6Result() *InfoResult {
	return &InfoResult{WiredIPv6: &WiredIPv6Status{
		Supported: true,
		Enabled:   true,
		Addresses: []ipv6portsettings.AddressInfo{
			{Address: linkLocalAddr, Type: ipv6portsettings.AddressTypeLinkLocal, State: ipv6portsettings.AddressStateValid},
		},
	}}
}

func TestInfoService_GetAMTInfo_WiredIPv6(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	expectWiredIPv6Enabled(mockWSMAN)

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{IPv6: true})
	require.NoError(t, err)
	require.NotNil(t, result.WiredIPv6)
	assert.True(t, result.WiredIPv6.Enabled)

	jsonBytes, err := json.Marshal(result)
	require.NoError(t, err)

	var decoded struct {
		WiredIPv6 struct {
			Supported bool `json:"supported"`
			Enabled   bool `json:"enabled"`
			Addresses []struct {
				Address string `json:"address"`
				Type    string `json:"type"`
				State   string `json:"state"`
			} `json:"addresses"`
		} `json:"wiredIPv6"`
	}

	require.NoError(t, json.Unmarshal(jsonBytes, &decoded))
	assert.True(t, decoded.WiredIPv6.Supported)
	assert.True(t, decoded.WiredIPv6.Enabled)
	require.Len(t, decoded.WiredIPv6.Addresses, 1)
	assert.Equal(t, linkLocalAddr, decoded.WiredIPv6.Addresses[0].Address)
	assert.Equal(t, "Link local", decoded.WiredIPv6.Addresses[0].Type)
	assert.Equal(t, "Valid", decoded.WiredIPv6.Addresses[0].State)
}

func TestInfoService_GetAMTInfo_WiredIPv6_ReadError(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, errors.New("WSMAN error"))

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{IPv6: true})
	require.NoError(t, err)
	assert.Nil(t, result.WiredIPv6)
}

func TestInfoService_GetAMTInfo_WiredIPv6_Unsupported(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetWiredIPv6Association().
		Return(elementsettingdata.ElementSettingData{}, fmt.Errorf("wrapped: %w", localamt.ErrIPv6NotSupported))

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{IPv6: true})
	require.NoError(t, err)
	require.NotNil(t, result.WiredIPv6)
	assert.False(t, result.WiredIPv6.Supported)
}

func TestInfoService_GetAMTInfo_DefaultReadsWiredIPv6(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	expectFullRead(mockAMT)

	mockWSMAN := mock.NewMockWSMANer(ctrl)
	mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return(nil, nil).AnyTimes()
	mockWSMAN.EXPECT().GetMPSSAP().Return(nil, nil).AnyTimes()
	expectWiredIPv6Enabled(mockWSMAN)

	service := NewInfoService(mockAMT, WithHECIAvailable(true))
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{})
	require.NoError(t, err)
	require.NotNil(t, result.WiredIPv6)
	assert.True(t, result.WiredIPv6.Enabled)
}

// An IPv6 read the user did not ask for (the default view) must not mark the
// other WSMAN-backed fields unavailable when it fails.
func TestInfoService_GetAMTInfo_DefaultIPv6ReadErrorIsSilent(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	expectFullRead(mockAMT)

	mockWSMAN := mock.NewMockWSMANer(ctrl)
	mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return(nil, nil).AnyTimes()
	mockWSMAN.EXPECT().GetMPSSAP().Return(nil, nil).AnyTimes()
	mockWSMAN.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, errors.New("WSMAN error"))

	service := NewInfoService(mockAMT, WithHECIAvailable(true))
	service.wsman = mockWSMAN

	cmd := &AmtInfoCmd{}

	result, err := service.GetAMTInfo(cmd)
	require.NoError(t, err)
	assert.Nil(t, result.WiredIPv6)
	assert.Empty(t, result.WSMANUnavailable)
	require.NotNil(t, result.ProxyAccessPoints)

	jsonBytes, err := json.Marshal(result)
	require.NoError(t, err)
	assert.NotContains(t, string(jsonBytes), "wsmanUnavailable")

	var table bytes.Buffer

	require.NoError(t, service.OutputTable(&table, result, cmd))
	assert.NotContains(t, table.String(), "WSMAN request failed")
}

// Explicit --ipv6 or --all still reports a failed IPv6 read as a WSMAN failure.
func TestInfoService_GetAMTInfo_ExplicitIPv6ReadErrorMarksWSMAN(t *testing.T) {
	for _, cmd := range []*AmtInfoCmd{{IPv6: true}, {All: true}} {
		ctrl := gomock.NewController(t)
		mockAMT := mock.NewMockInterface(ctrl)
		expectFullRead(mockAMT)

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return(nil, nil).AnyTimes()
		mockWSMAN.EXPECT().GetMPSSAP().Return(nil, nil).AnyTimes()
		mockWSMAN.EXPECT().GetPublicKeyCerts().Return(nil, nil).AnyTimes()
		mockWSMAN.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, errors.New("WSMAN error"))

		service := NewInfoService(mockAMT, WithHECIAvailable(true))
		service.wsman = mockWSMAN

		result, err := service.GetAMTInfo(cmd)
		require.NoError(t, err)
		assert.Nil(t, result.WiredIPv6)
		assert.NotEmpty(t, result.WSMANUnavailable)
	}
}

// --sync never sends the IPv6 status, so it must not read it.
func TestInfoService_GetAMTInfo_SyncSkipsWiredIPv6(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	expectFullRead(mockAMT)

	// No IPv6 expectations: gomock fails the test on any IPv6 WSMAN call.
	mockWSMAN := mock.NewMockWSMANer(ctrl)
	mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return(nil, nil).AnyTimes()
	mockWSMAN.EXPECT().GetMPSSAP().Return(nil, nil).AnyTimes()
	mockWSMAN.EXPECT().GetPublicKeyCerts().Return(nil, nil).AnyTimes()

	service := NewInfoService(mockAMT, WithHECIAvailable(true))
	service.wsman = mockWSMAN

	// readInfo runs a sync with All set.
	result, err := service.GetAMTInfo(&AmtInfoCmd{Sync: true, All: true})
	require.NoError(t, err)
	assert.Nil(t, result.WiredIPv6)
}

func TestInfoService_GetAMTInfo_VerAloneSkipsWiredIPv6(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)

	// No expectations: gomock fails the test on any WSMAN call.
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	service := NewInfoService(mockAMT, WithHECIAvailable(true))
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{Ver: true})
	require.NoError(t, err)
	assert.Nil(t, result.WiredIPv6)
}

func TestAmtInfoCmd_HasNoFlagsSet_IPv6(t *testing.T) {
	assert.False(t, (&AmtInfoCmd{IPv6: true}).HasNoFlagsSet())
}

func TestAmtInfoCmd_Run_WiredIPv6_WSMANUnavailableExitsZero(t *testing.T) {
	for _, ctx := range []Context{{}, {JsonOutput: true}, {TableOutput: true}} {
		ctrl := gomock.NewController(t)

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetControlMode().Return(1, nil)

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().GetWiredIPv6Association().
			Return(elementsettingdata.ElementSettingData{}, errors.New("connection refused"))
		mockWSMAN.EXPECT().Close().Return(nil)

		cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true, WSMan: mockWSMAN}, IPv6: true}
		ctx.AMTCommand = mockAMT

		var err error

		captureStdout(t, func() { err = cmd.Run(&ctx) })

		require.NoError(t, err)
	}
}

func TestBuildWiredIPv6Section(t *testing.T) {
	ipv6 := &AmtInfoCmd{IPv6: true}

	t.Run("enabled lists each address with type and state", func(t *testing.T) {
		out := buildWiredIPv6Section(enabledIPv6Result(), ipv6, false, true)

		assert.Contains(t, out, "IPv6")
		assert.Contains(t, out, "Enabled")
		assert.Contains(t, out, linkLocalAddr)
		assert.Contains(t, out, "Link local, Valid")
	})

	t.Run("disabled", func(t *testing.T) {
		out := buildWiredIPv6Section(&InfoResult{WiredIPv6: &WiredIPv6Status{Supported: true}}, ipv6, false, true)

		assert.Contains(t, out, "Disabled")
	})

	t.Run("unsupported", func(t *testing.T) {
		out := buildWiredIPv6Section(&InfoResult{WiredIPv6: &WiredIPv6Status{}}, ipv6, false, true)

		assert.Contains(t, out, "Not supported")
	})

	t.Run("WSMAN unavailable shows the reason", func(t *testing.T) {
		out := buildWiredIPv6Section(&InfoResult{WSMANUnavailable: certReason}, ipv6, false, true)

		assert.Contains(t, out, "Unavailable ("+certReason+")")
	})

	t.Run("other read failure when requested", func(t *testing.T) {
		out := buildWiredIPv6Section(&InfoResult{}, ipv6, false, true)

		assert.Contains(t, out, "IPv6 status could not be retrieved")
	})

	t.Run("default view hides a failed read", func(t *testing.T) {
		assert.Empty(t, buildWiredIPv6Section(&InfoResult{}, &AmtInfoCmd{}, true, true))
	})

	t.Run("without HECI a failed read is not reported", func(t *testing.T) {
		assert.Empty(t, buildWiredIPv6Section(&InfoResult{}, ipv6, false, false))
	})

	t.Run("not requested", func(t *testing.T) {
		assert.Empty(t, buildWiredIPv6Section(enabledIPv6Result(), &AmtInfoCmd{Ver: true}, false, true))
	})
}

func TestInfoService_OutputText_WiredIPv6(t *testing.T) {
	var out bytes.Buffer

	service := NewInfoService(nil, WithHECIAvailable(true))
	require.NoError(t, service.OutputText(&out, enabledIPv6Result(), &AmtInfoCmd{IPv6: true}))

	assert.Contains(t, out.String(), "Enabled")
	assert.Contains(t, out.String(), linkLocalAddr)
	assert.Contains(t, out.String(), "Link local, Valid")
}

func TestInfoService_OutputTable_WiredIPv6(t *testing.T) {
	tests := []struct {
		name   string
		result *InfoResult
		cmd    *AmtInfoCmd
		want   []string
		absent []string
	}{
		{
			name:   "enabled",
			result: enabledIPv6Result(),
			cmd:    &AmtInfoCmd{IPv6: true},
			want:   []string{"Wired IPv6", "--ipv6", "Enabled", linkLocalAddr, "Link local, Valid"},
		},
		{
			name:   "disabled",
			result: &InfoResult{WiredIPv6: &WiredIPv6Status{Supported: true}},
			cmd:    &AmtInfoCmd{IPv6: true},
			want:   []string{"Disabled"},
		},
		{
			name:   "unsupported",
			result: &InfoResult{WiredIPv6: &WiredIPv6Status{}},
			cmd:    &AmtInfoCmd{IPv6: true},
			want:   []string{"Not supported"},
		},
		{
			name:   "WSMAN unavailable",
			result: &InfoResult{WSMANUnavailable: certReason},
			cmd:    &AmtInfoCmd{IPv6: true},
			want:   []string{"Unavailable", certReason},
		},
		{
			name:   "other read failure",
			result: &InfoResult{},
			cmd:    &AmtInfoCmd{All: true},
			want:   []string{"Unavailable", "IPv6 status could not be retrieved"},
		},
		{
			name:   "default view hides a failed read",
			result: &InfoResult{AMT: "16.1.25"},
			cmd:    &AmtInfoCmd{},
			absent: []string{"Wired IPv6"},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer

			require.NoError(t, NewInfoService(nil).OutputTable(&out, tt.result, tt.cmd))

			for _, s := range tt.want {
				assert.Contains(t, out.String(), s)
			}

			for _, s := range tt.absent {
				assert.NotContains(t, out.String(), s)
			}
		})
	}
}
