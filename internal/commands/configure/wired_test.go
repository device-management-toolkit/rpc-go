/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package configure

import (
	"errors"
	"testing"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/ethernetport"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ieee8021x"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands"
	localamt "github.com/device-management-toolkit/rpc-go/v2/internal/local/amt"
	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func TestWiredCmd_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cmd     *WiredCmd
		wantErr bool
	}{
		{
			name: "invalid - no configuration specified",
			cmd: &WiredCmd{
				ConfigureBaseCmd: ConfigureBaseCmd{},
			},
			wantErr: true,
		},
		{
			name: "invalid - unsupported 802.1x authentication protocol",
			cmd: &WiredCmd{
				ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}},
				DHCPEnabled: func() *bool {
					b := true

					return &b
				}(),
				IEEE8021xAuthenticationProtocol: 1,
			},
			wantErr: true,
		},
		{
			name: "valid static IP configuration",
			cmd: &WiredCmd{
				ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}},
				IPAddress:        "192.168.1.100",
				SubnetMask:       "255.255.255.0",
				Gateway:          "192.168.1.1",
				PrimaryDNS:       "8.8.8.8",
				SecondaryDNS:     "8.8.4.4",
			},
			wantErr: false,
		},
		{
			name: "valid DHCP configuration",
			cmd: &WiredCmd{
				ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}},
				DHCPEnabled: func() *bool {
					b := true

					return &b
				}(),
			},
			wantErr: false,
		},
		{
			name: "invalid - DHCP with static IP",
			cmd: &WiredCmd{
				ConfigureBaseCmd: ConfigureBaseCmd{},
				DHCPEnabled: func() *bool {
					b := true

					return &b
				}(),
				IPAddress: "192.168.1.100",
			},
			wantErr: true,
		},
		{
			name:    "invalid - incomplete static IP",
			cmd:     &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{}, IPAddress: "192.168.1.100"}, // Missing subnet mask, gateway, DNS
			wantErr: true,
		},
		{
			name:    "invalid - bad IP format",
			cmd:     &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{}, IPAddress: "invalid-ip", SubnetMask: "255.255.255.0", Gateway: "192.168.1.1", PrimaryDNS: "8.8.8.8"},
			wantErr: true,
		},
		{
			name: "valid - DHCP with 802.1x",
			cmd: &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, IEEE8021xProfileName: "test8021x", IEEE8021xUsername: "testuser", IEEE8021xPassword: "testpass", IEEE8021xAuthenticationProtocol: 2, IEEE8021xCACert: "test-ca-cert", DHCPEnabled: func() *bool {
				b := true

				return &b
			}()},
			wantErr: false,
		},
		{
			name:    "valid - static IP with 802.1x",
			cmd:     &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, IEEE8021xProfileName: "test8021x", IEEE8021xUsername: "testuser", IEEE8021xAuthenticationProtocol: 0, IEEE8021xPrivateKey: "test-private-key", IEEE8021xClientCert: "test-client-cert", IEEE8021xCACert: "test-ca-cert", IPAddress: "192.168.1.100", SubnetMask: "255.255.255.0", Gateway: "192.168.1.1", PrimaryDNS: "8.8.8.8"},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cmd.Validate()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestWiredCmd_Run(t *testing.T) {
	// TODO: Add mock-based integration tests
	// These would require mocking:
	// - cmd.WSMan.GetEthernetSettings()
	// - cmd.WSMan.PutEthernetSettings()
	// - cmd.WSMan.GetIPSIEEE8021xSettings()
	// - cmd.WSMan.PutIPSIEEE8021xSettings()
	// - cmd.WSMan.SetIPSIEEE8021xCertificates()
	t.Run("structure_validation", func(t *testing.T) {
		cmd := &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{}, IPAddress: "192.168.1.100", SubnetMask: "255.255.255.0", Gateway: "192.168.1.1", PrimaryDNS: "8.8.8.8", SecondaryDNS: "8.8.4.4"}

		// Verify command has required fields (password now provided via global context, not struct)
		assert.NotEmpty(t, cmd.IPAddress)
		assert.NotEmpty(t, cmd.SubnetMask)
		assert.NotEmpty(t, cmd.Gateway)
		assert.NotEmpty(t, cmd.PrimaryDNS)
		assert.NotEmpty(t, cmd.SecondaryDNS)
	})

	t.Run("8021x_validation", func(t *testing.T) {
		cmd := &WiredCmd{ConfigureBaseCmd: ConfigureBaseCmd{}, IEEE8021xProfileName: "test8021x", IEEE8021xUsername: "testuser", IEEE8021xPassword: "testpass", IEEE8021xAuthenticationProtocol: 2, IEEE8021xCACert: "test-ca-cert", DHCPEnabled: func() *bool {
			b := true

			return &b
		}()}

		// Verify IEEE 802.1x fields are properly set
		assert.NotEmpty(t, cmd.IEEE8021xProfileName)
		assert.NotEmpty(t, cmd.IEEE8021xUsername)
		assert.NotEmpty(t, cmd.IEEE8021xPassword)
		assert.Equal(t, 2, cmd.IEEE8021xAuthenticationProtocol)
		assert.NotEmpty(t, cmd.IEEE8021xCACert)
	})
}

func TestWiredCmd_Run_PortSelection(t *testing.T) {
	dhcp := true

	newCmd := func(w *mock.MockWSMANer) *WiredCmd {
		return &WiredCmd{
			ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{WSMan: w}},
			DHCPEnabled:      &dhcp,
		}
	}

	t.Run("wireless_only_device_skips_without_writing", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		// LAN-less device: the only port is the wireless NIC. Writing wired
		// settings to it fails with e:UnsupportedFeature and aborts the profile.
		mockWSMAN.EXPECT().GetEthernetSettings().Return([]ethernetport.SettingsResponse{
			{InstanceID: wirelessPortInstanceID, MACAddress: "e0-d0-45-c2-fd-fd", PhysicalConnectionType: ethernetport.PhysicalConnectionWirelessLAN},
		}, nil)

		err := newCmd(mockWSMAN).Run(&commands.Context{AMTPassword: "test-pass"})
		assert.NoError(t, err)
	})

	t.Run("targets_wired_port_not_first_entry", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		mockWSMAN.EXPECT().GetEthernetSettings().Return([]ethernetport.SettingsResponse{
			{InstanceID: wirelessPortInstanceID, MACAddress: "aa-bb-cc-dd-ee-02", PhysicalConnectionType: ethernetport.PhysicalConnectionWirelessLAN},
			{InstanceID: wiredPortInstanceID, MACAddress: "aa-bb-cc-dd-ee-01"},
		}, nil)
		mockWSMAN.EXPECT().PutEthernetSettings(gomock.Any(), wiredPortInstanceID).Return(ethernetport.Response{}, nil)

		var settings ieee8021x.Response

		settings.Body.IEEE8021xSettingsResponse.Enabled = 3
		mockWSMAN.EXPECT().GetIPSIEEE8021xSettings().Return(settings, nil)

		err := newCmd(mockWSMAN).Run(&commands.Context{AMTPassword: "test-pass"})
		assert.NoError(t, err)
	})

	t.Run("no_ports_is_an_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().GetEthernetSettings().Return(nil, nil)

		err := newCmd(mockWSMAN).Run(&commands.Context{AMTPassword: "test-pass"})
		assert.Error(t, err)
	})
}

func boolPtr(b bool) *bool { return &b }

// wiredIPv6Association is the CIM_ElementSettingData returned for the wired
// IPv6 association, with IsCurrent set from enabled.
func wiredIPv6Association(enabled bool) elementsettingdata.ElementSettingData {
	item := elementsettingdata.ElementSettingData{IsDefault: 1, IsCurrent: elementsettingdata.IsCurrentNotCurrent}
	if enabled {
		item.IsCurrent = elementsettingdata.IsCurrentCurrent
	}

	return item
}

// setIPv6AddressTiming sets the address wait and a 1ms poll so tests run fast.
func setIPv6AddressTiming(t *testing.T, wait time.Duration) {
	t.Helper()

	oldWait, oldPoll := ipv6AddressWait, ipv6AddressPoll
	ipv6AddressWait, ipv6AddressPoll = wait, time.Millisecond

	t.Cleanup(func() { ipv6AddressWait, ipv6AddressPoll = oldWait, oldPoll })
}

func logMessages(hook *logtest.Hook) []string {
	messages := make([]string, 0, len(hook.AllEntries()))
	for _, entry := range hook.AllEntries() {
		messages = append(messages, entry.Message)
	}

	return messages
}

const (
	linkLocalAddressInfo = "fe80::1234,0,1"
	globalAddressInfo    = "2001:db8::10,1,3"
)

func TestWiredCmd_Validate_IPv6(t *testing.T) {
	base := ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}

	tests := []struct {
		name    string
		cmd     *WiredCmd
		wantErr string
	}{
		{name: "ipv6 enable alone", cmd: &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true)}},
		{name: "ipv6 disable alone", cmd: &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(false)}},
		{name: "ipv6 with dhcp=false and no static is ipv6-only", cmd: &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), DHCPEnabled: boolPtr(false)}},
		{name: "ipv6 with dhcp", cmd: &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), DHCPEnabled: boolPtr(true)}},
		{
			name:    "ipv6 with dhcp and static still rejected",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), DHCPEnabled: boolPtr(true), IPAddress: "192.168.1.100"},
			wantErr: "cannot specify static IP settings when DHCP is enabled",
		},
		{
			name:    "ipv6 with incomplete static still rejected",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), IPAddress: "192.168.1.100"},
			wantErr: "subnet mask is required for static configuration",
		},
		{
			name:    "ipv6 with 802.1x profile and no IPv4 choice",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), IEEE8021xProfileName: "x"},
			wantErr: "802.1x/Enterprise Assistant settings (including IEEE8021X_*/EA_* environment variables) require -dhcp or static IP settings",
		},
		{
			name:    "ipv6 with EA address and no IPv4 choice",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), EAAddress: "https://ea.example.com"},
			wantErr: "802.1x/Enterprise Assistant settings (including IEEE8021X_*/EA_* environment variables) require -dhcp or static IP settings",
		},
		{
			name:    "ipv6 with ipsync and no IPv4 choice",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), IPSyncEnabled: true},
			wantErr: "must specify -dhcp or static IP settings (ipaddress, subnetmask, gateway, primarydns)",
		},
		{
			name:    "ipv6 with 802.1x password only (e.g. from IEEE8021X_PASSWORD) and no IPv4 choice",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IPv6Enabled: boolPtr(true), IEEE8021xPassword: "secret"},
			wantErr: "802.1x/Enterprise Assistant settings (including IEEE8021X_*/EA_* environment variables) require -dhcp or static IP settings",
		},
		{
			name:    "802.1x profile without ipv6 keeps the generic message",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, IEEE8021xProfileName: "x"},
			wantErr: "must specify -dhcp or static IP settings (ipaddress, subnetmask, gateway, primarydns)",
		},
		{
			name:    "dhcp=false without ipv6 still rejected",
			cmd:     &WiredCmd{ConfigureBaseCmd: base, DHCPEnabled: boolPtr(false)},
			wantErr: "must specify -dhcp or static IP settings (ipaddress, subnetmask, gateway, primarydns)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cmd.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr)
			}
		})
	}
}

func TestWiredCmd_Run_IPv6(t *testing.T) {
	ctx := &commands.Context{AMTPassword: "test-pass"}

	newCmd := func(w *mock.MockWSMANer, enable bool) *WiredCmd {
		return &WiredCmd{
			ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{WSMan: w}},
			IPv6Enabled:      boolPtr(enable),
		}
	}

	expectIPv4DHCP := func(w *mock.MockWSMANer) *gomock.Call {
		w.EXPECT().GetEthernetSettings().Return([]ethernetport.SettingsResponse{{InstanceID: wiredPortInstanceID}}, nil)

		put := w.EXPECT().PutEthernetSettings(gomock.Any(), wiredPortInstanceID).Return(ethernetport.Response{}, nil)

		var settings ieee8021x.Response

		settings.Body.IEEE8021xSettingsResponse.Enabled = 3
		w.EXPECT().GetIPSIEEE8021xSettings().Return(settings, nil)

		return put
	}

	t.Run("ipv6 alone touches only the IPv6 methods", func(t *testing.T) {
		setIPv6AddressTiming(t, time.Second)

		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := wiredIPv6Association(false)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, true).Return(nil)
		w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{CurrentAddressInfo: []string{linkLocalAddressInfo}}, nil)

		cmd := newCmd(w, true)
		assert.NoError(t, cmd.Validate())
		assert.NoError(t, cmd.Run(ctx))
		assert.Contains(t, logMessages(hook), "fe80::1234 (Link local, Valid)")
	})

	t.Run("dhcp without ipv6 makes no IPv6 calls", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		expectIPv4DHCP(w)

		cmd := &WiredCmd{
			ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{WSMan: w}},
			DHCPEnabled:      boolPtr(true),
		}
		assert.NoError(t, cmd.Run(ctx))
	})

	t.Run("enable when disabled polls until a link-local address appears", func(t *testing.T) {
		setIPv6AddressTiming(t, time.Second)

		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := wiredIPv6Association(false)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, true).Return(nil)
		gomock.InOrder(
			w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{}, nil),
			w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{CurrentAddressInfo: []string{globalAddressInfo}}, nil),
			w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{CurrentAddressInfo: []string{linkLocalAddressInfo, globalAddressInfo}}, nil),
		)

		assert.NoError(t, newCmd(w, true).Run(ctx))

		messages := logMessages(hook)
		assert.Contains(t, messages, "fe80::1234 (Link local, Valid)")
		assert.Contains(t, messages, "2001:db8::10 (Router advertised, Preferred or deprecated)")
		assert.NotContains(t, messages, "AMT IPv6 is enabled; addresses have not appeared yet")
	})

	t.Run("enable warns when no link-local address appears in time", func(t *testing.T) {
		setIPv6AddressTiming(t, 0)

		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := wiredIPv6Association(false)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, true).Return(nil)
		w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{}, nil)

		assert.NoError(t, newCmd(w, true).Run(ctx))
		assert.Contains(t, logMessages(hook), "AMT IPv6 is enabled; addresses have not appeared yet")
	})

	t.Run("enable when already enabled does not Put", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(wiredIPv6Association(true), nil)
		w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{CurrentAddressInfo: []string{linkLocalAddressInfo}}, nil)

		assert.NoError(t, newCmd(w, true).Run(ctx))

		messages := logMessages(hook)
		assert.Contains(t, messages, "AMT wired IPv6 is already enabled")
		assert.Contains(t, messages, "fe80::1234 (Link local, Valid)")
	})

	t.Run("disable when already disabled does not Put", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(wiredIPv6Association(false), nil)

		assert.NoError(t, newCmd(w, false).Run(ctx))
		assert.Contains(t, logMessages(hook), "AMT wired IPv6 is already disabled")
	})

	t.Run("disable when enabled Puts NotCurrent and does not poll", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := wiredIPv6Association(true)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, false).Return(nil)

		assert.NoError(t, newCmd(w, false).Run(ctx))
		assert.Contains(t, logMessages(hook), "AMT wired IPv6 disabled")
	})

	t.Run("unsupported enable is an error", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, localamt.ErrIPv6NotSupported)

		assert.EqualError(t, newCmd(w, true).Run(ctx), "this device's AMT does not support IPv6 on the wired port")
	})

	t.Run("unsupported enable with warn-only warns", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, localamt.ErrIPv6NotSupported)

		cmd := newCmd(w, true)
		cmd.IPv6UnsupportedWarnOnly = true

		assert.NoError(t, cmd.Run(ctx))

		entry := hook.LastEntry()
		if assert.NotNil(t, entry) {
			assert.Equal(t, logrus.WarnLevel, entry.Level)
			assert.Equal(t, "this device's AMT does not support IPv6 on the wired port", entry.Message)
		}
	})

	t.Run("unsupported disable is a silent no-op", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, localamt.ErrIPv6NotSupported)

		assert.NoError(t, newCmd(w, false).Run(ctx))
	})

	t.Run("dhcp=false with ipv6 skips the IPv4 block", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(wiredIPv6Association(false), nil)

		cmd := newCmd(w, false)
		cmd.DHCPEnabled = boolPtr(false)

		assert.NoError(t, cmd.Validate())
		assert.NoError(t, cmd.Run(ctx))
	})

	wirelessOnly := func(w *mock.MockWSMANer) {
		w.EXPECT().GetEthernetSettings().Return([]ethernetport.SettingsResponse{
			{InstanceID: wirelessPortInstanceID, PhysicalConnectionType: ethernetport.PhysicalConnectionWirelessLAN},
		}, nil)
		w.EXPECT().GetWiredIPv6Association().Return(elementsettingdata.ElementSettingData{}, localamt.ErrIPv6NotSupported)
	}

	t.Run("wireless-only device with dhcp and ipv6 enable returns unsupported unwrapped", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		wirelessOnly(w)

		cmd := newCmd(w, true)
		cmd.DHCPEnabled = boolPtr(true)

		assert.EqualError(t, cmd.Run(ctx), "this device's AMT does not support IPv6 on the wired port")
	})

	t.Run("wireless-only device with dhcp and ipv6 enable warn-only warns", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		wirelessOnly(w)

		cmd := newCmd(w, true)
		cmd.DHCPEnabled = boolPtr(true)
		cmd.IPv6UnsupportedWarnOnly = true

		assert.NoError(t, cmd.Run(ctx))

		entry := hook.LastEntry()
		if assert.NotNil(t, entry) {
			assert.Equal(t, logrus.WarnLevel, entry.Level)
			assert.Equal(t, "this device's AMT does not support IPv6 on the wired port", entry.Message)
		}
	})

	t.Run("wireless-only device with dhcp and ipv6 disable is a silent no-op", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		wirelessOnly(w)

		cmd := newCmd(w, false)
		cmd.DHCPEnabled = boolPtr(true)

		assert.NoError(t, cmd.Run(ctx))
	})

	t.Run("disable when IsCurrent is unknown Puts NotCurrent", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := elementsettingdata.ElementSettingData{IsDefault: 1}
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, false).Return(nil)

		assert.NoError(t, newCmd(w, false).Run(ctx))
	})

	t.Run("address read failure after enable Put only warns", func(t *testing.T) {
		setIPv6AddressTiming(t, time.Second)

		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		association := wiredIPv6Association(false)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil)
		w.EXPECT().SetWiredIPv6Association(association, true).Return(nil)
		w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{}, errReadFailed)

		assert.NoError(t, newCmd(w, true).Run(ctx))

		entry := hook.LastEntry()
		if assert.NotNil(t, entry) {
			assert.Equal(t, logrus.WarnLevel, entry.Level)
			assert.Contains(t, entry.Message, errReadFailed.Error())
		}
	})

	t.Run("address read failure when already enabled only warns", func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer hook.Reset()

		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetWiredIPv6Association().Return(wiredIPv6Association(true), nil)
		w.EXPECT().GetWiredIPv6Settings().Return(ipv6portsettings.IPv6PortSettings{}, errReadFailed)

		assert.NoError(t, newCmd(w, true).Run(ctx))

		entry := hook.LastEntry()
		if assert.NotNil(t, entry) {
			assert.Equal(t, logrus.WarnLevel, entry.Level)
			assert.Contains(t, entry.Message, errReadFailed.Error())
		}
	})

	t.Run("IPv4 failure with ipv6 says IPv6 was not changed", func(t *testing.T) {
		// No IPv6 expectations: gomock fails the test on any IPv6 call.
		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetEthernetSettings().Return(nil, errReadFailed)

		cmd := newCmd(w, true)
		cmd.DHCPEnabled = boolPtr(true)

		err := cmd.Run(ctx)
		assert.ErrorIs(t, err, errReadFailed)
		assert.EqualError(t, err, "failed to get current ethernet settings: read failed (IPv6 not changed)")
	})

	t.Run("IPv4 failure without ipv6 keeps its message", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		w.EXPECT().GetEthernetSettings().Return(nil, errReadFailed)

		cmd := &WiredCmd{
			ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{WSMan: w}},
			DHCPEnabled:      boolPtr(true),
		}

		assert.EqualError(t, cmd.Run(ctx), "failed to get current ethernet settings: read failed")
	})

	t.Run("IPv6 failure after IPv4 Put is wrapped", func(t *testing.T) {
		w := mock.NewMockWSMANer(gomock.NewController(t))
		ipv4Put := expectIPv4DHCP(w)

		association := wiredIPv6Association(false)
		w.EXPECT().GetWiredIPv6Association().Return(association, nil).After(ipv4Put)
		w.EXPECT().SetWiredIPv6Association(association, true).Return(errPutFailed)

		cmd := newCmd(w, true)
		cmd.DHCPEnabled = boolPtr(true)

		err := cmd.Run(ctx)
		assert.ErrorIs(t, err, errPutFailed)
		assert.ErrorContains(t, err, "wired IPv4 settings were applied, but IPv6 configuration failed: ")
	})
}

var (
	errPutFailed  = errors.New("put failed")
	errReadFailed = errors.New("read failed")
)
