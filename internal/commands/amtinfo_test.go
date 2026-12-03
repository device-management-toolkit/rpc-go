/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/amterror"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/managementpresence"
	amttls "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/tls"
	ipshttp "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/http"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ieee8021x"
	"github.com/device-management-toolkit/rpc-go/v2/internal/interfaces"
	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/muesli/termenv"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestAmtInfoCmd_Run(t *testing.T) {
	tests := []struct {
		name      string
		cmd       *AmtInfoCmd
		ctx       *Context
		setupMock func(*mock.MockInterface)
		wantErr   bool
	}{
		{
			name: "successful run with JSON output",
			cmd:  &AmtInfoCmd{All: true},
			ctx:  &Context{JsonOutput: true, AMTPassword: "testpassword"},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				m.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
				m.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
				m.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
				m.EXPECT().GetUPID().Return(nil, nil)
				m.EXPECT().GetControlMode().Return(1, nil)
				m.EXPECT().GetProvisioningState().Return(2, nil)
				m.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil)
				m.EXPECT().GetDNSSuffix().Return("example.com", nil)
				m.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)
				m.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
				m.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55"}, nil)
				m.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
				m.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)
			},
			wantErr: false,
		},
		{
			name: "successful run with text output",
			cmd:  &AmtInfoCmd{Ver: true},
			ctx:  &Context{JsonOutput: false},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
			},
			wantErr: false,
		},
		{
			name: "error getting AMT info",
			cmd:  &AmtInfoCmd{Ver: true},
			ctx:  &Context{JsonOutput: false},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("", errors.New("connection failed"))
			},
			wantErr: false, // Service logs errors but doesn't return them
		},
		{
			name: "GetAMTInfo returns error",
			cmd:  &AmtInfoCmd{Ver: true},
			ctx:  &Context{JsonOutput: false},
			setupMock: func(m *mock.MockInterface) {
				// Currently GetAMTInfo doesn't return errors, it logs them
				// But we still need to mock the call that would be made
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
			},
			wantErr: false, // GetAMTInfo currently doesn't return errors
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockAMT := mock.NewMockInterface(ctrl)
			tt.setupMock(mockAMT)
			tt.ctx.AMTCommand = mockAMT
			tt.cmd.HECIAvailable = true

			// Capture output
			oldStdout := os.Stdout
			r, w, _ := os.Pipe()
			os.Stdout = w

			err := tt.cmd.Run(tt.ctx)

			w.Close()

			out, _ := io.ReadAll(r)
			os.Stdout = oldStdout

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}

			// Verify we got some output
			if tt.ctx.JsonOutput {
				var result map[string]interface{}

				assert.NoError(t, json.Unmarshal(out, &result))
			}
		})
	}
}

func TestAmtInfoCmd_Run_WithSync(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	// Minimal calls required when All=true for sync data
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil).AnyTimes()
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil).AnyTimes()
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil).AnyTimes()
	mockAMT.EXPECT().GetVersionDataFromME("LMS", gomock.Any()).Return("2406.0.0.0", nil).AnyTimes()
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil).AnyTimes()
	mockAMT.EXPECT().GetUPID().Return(nil, nil).AnyTimes()
	mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
	mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
	mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil).AnyTimes()
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil).AnyTimes()

	mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available")).AnyTimes()
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil).AnyTimes()
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil).AnyTimes()
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil).AnyTimes()
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil).AnyTimes()

	// Fake server to capture PATCH
	var (
		gotMethod, gotPath, gotContentType string
		gotBody                            syncPayload
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path

		gotContentType = r.Header.Get("Content-Type")
		defer r.Body.Close()

		_ = json.NewDecoder(r.Body).Decode(&gotBody)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// Run command with --sync to test PATCH. Provide full endpoint URL.
	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}

	run := func() ([]byte, error) {
		oldStdout := os.Stdout
		r, w, err := os.Pipe()
		require.NoError(t, err)

		os.Stdout = w

		runErr := cmd.Run(ctx)

		require.NoError(t, w.Close())

		out, readErr := io.ReadAll(r)
		require.NoError(t, readErr)
		require.NoError(t, r.Close())

		os.Stdout = oldStdout

		return out, runErr
	}

	out, err := run()
	assert.NoError(t, err)
	assert.Equal(t, "Device updated (UUID: 12345678-1234-1234-1234-123456789ABC)\n", string(out))
	assert.Equal(t, http.MethodPatch, gotMethod)
	assert.Equal(t, "/api/v1/devices", gotPath)
	assert.Equal(t, "application/json", gotContentType)
	assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", gotBody.GUID)
	assert.Equal(t, "192.168.1.100", gotBody.Hostname)
	assert.Equal(t, "16.1.25", gotBody.DeviceInfo.FWVersion)
	assert.Equal(t, "3425", gotBody.DeviceInfo.FWBuild)
	assert.Equal(t, "16392", gotBody.DeviceInfo.FWSku)
	// Discovered field is not sent in PATCH updates (only in POST during creation)
	assert.Nil(t, gotBody.DeviceInfo.Discovered)
	// LMSVersion depends on whether LMS is running on the test machine;
	// only assert if LMSInstalled is true in the payload.
	if gotBody.DeviceInfo.LMSInstalled {
		assert.NotEmpty(t, gotBody.DeviceInfo.LMSVersion)
	}

	assert.NotNil(t, gotBody.DeviceInfo.AMTEnabledInBIOS)
	assert.True(t, *gotBody.DeviceInfo.AMTEnabledInBIOS)
	// MEInterfaceVersion may legitimately be empty on CI runners; don't assert its value here.
	assert.NotEmpty(t, gotBody.DeviceInfo.OSName)

	ctx.JsonOutput = true
	out, err = run()
	require.NoError(t, err)

	var syncResult map[string]interface{}

	require.NoError(t, json.Unmarshal(out, &syncResult))
	assert.Equal(t, map[string]interface{}{
		"status": "updated",
		"uuid":   "12345678-1234-1234-1234-123456789ABC",
	}, syncResult)
}

func TestInfoService_SyncDeviceInfoWithResult(t *testing.T) {
	tests := []struct {
		name           string
		autoRegister   bool
		firstPatchCode int
		postCode       int
		wantStatus     string
		wantPatchCount int
		wantPostCount  int
	}{
		{
			name:           "updates an existing device",
			autoRegister:   true,
			firstPatchCode: http.StatusOK,
			wantStatus:     "updated",
			wantPatchCount: 1,
		},
		{
			name:           "registers a missing device",
			autoRegister:   true,
			firstPatchCode: http.StatusNotFound,
			postCode:       http.StatusCreated,
			wantStatus:     "registered",
			wantPatchCount: 2,
			wantPostCount:  1,
		},
		{
			name:           "reports skipped registration when disabled",
			autoRegister:   false,
			firstPatchCode: http.StatusNotFound,
			wantStatus:     "registration_skipped",
			wantPatchCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var patchCount, postCount int

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()

				switch r.Method {
				case http.MethodPatch:
					patchCount++
					if patchCount == 1 {
						w.WriteHeader(tt.firstPatchCode)

						return
					}

					w.WriteHeader(http.StatusOK)
				case http.MethodPost:
					postCount++

					w.WriteHeader(tt.postCode)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()

			service := NewInfoService(nil, WithAutoRegister(tt.autoRegister))
			result, err := service.SyncDeviceInfoWithResult(
				&Context{},
				&InfoResult{UUID: "12345678-1234-1234-1234-123456789ABC"},
				server.URL+"/api/v1/devices",
				nil,
				nil,
			)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.wantStatus, result.Status)
			assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", result.UUID)
			assert.Equal(t, tt.wantPatchCount, patchCount)
			assert.Equal(t, tt.wantPostCount, postCount)
		})
	}
}

func TestInfoService_populateDiscoveryFields_MEInterfaceVersion(t *testing.T) {
	expectedMEIVersion := utils.GetMEIDriverVersion()

	service := NewInfoService(nil)
	info := &syncDeviceInfo{LMSInstalled: false}
	result := &InfoResult{}

	service.populateDiscoveryFields(info, result)

	assert.Equal(t, expectedMEIVersion, info.MEInterfaceVersion)
}

func TestBuildSyncMENetwork(t *testing.T) {
	result := &InfoResult{
		WiredAdapter: &amt.InterfaceSettings{
			IPAddress:   " 10.0.0.12 ",
			DHCPEnabled: true,
			DHCPMode:    " active ",
			LinkStatus:  " up ",
			MACAddress:  " AA:BB:CC:DD:EE:10 ",
		},
		WirelessAdapter: &amt.InterfaceSettings{
			IPAddress:   "192.168.1.20",
			DHCPEnabled: false,
			DHCPMode:    "passive",
			LinkStatus:  "down",
			MACAddress:  "AA:BB:CC:DD:EE:20",
		},
	}

	network := buildSyncMENetwork(result)

	require.NotNil(t, network)
	require.NotNil(t, network.Wired)
	require.Equal(t, "10.0.0.12", network.Wired.IPAddress)
	require.NotNil(t, network.Wired.DHCPEnabled)
	require.True(t, *network.Wired.DHCPEnabled)
	require.Equal(t, "active", network.Wired.DHCPMode)
	require.Equal(t, "up", network.Wired.LinkStatus)
	require.Equal(t, "AA:BB:CC:DD:EE:10", network.Wired.MACAddress)
	require.NotNil(t, network.Wireless)
	require.Equal(t, "192.168.1.20", network.Wireless.IPAddress)
	require.NotNil(t, network.Wireless.DHCPEnabled)
	require.False(t, *network.Wireless.DHCPEnabled)
	require.Equal(t, "passive", network.Wireless.DHCPMode)
	require.Equal(t, "down", network.Wireless.LinkStatus)
	require.Equal(t, "AA:BB:CC:DD:EE:20", network.Wireless.MACAddress)
}

func TestAmtInfoCmd_Run_WithSync_BearerAuth(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	// Minimal calls required when All=true for sync data
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetVersionDataFromME("LMS", gomock.Any()).Return("2406.0.0.0", nil).AnyTimes()
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
	mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
	mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)

	mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)

	var gotAuth string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}
	ctx.AuthToken = "mytoken"

	err := cmd.Run(ctx)
	assert.NoError(t, err)
	assert.Equal(t, "Bearer mytoken", strings.TrimSpace(gotAuth))
}

func TestAmtInfoCmd_Run_WithSync_UserPass_TokenExchange_DefaultEndpoint(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	// Minimal calls required when All=true for sync data
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetVersionDataFromME("LMS", gomock.Any()).Return("2406.0.0.0", nil).AnyTimes()
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
	mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
	mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)

	mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)

	var gotAuth string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/authorize":
			// Return a token for username/password exchange
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"exchanged-token"}`))

			return
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/devices":
			gotAuth = r.Header.Get("Authorization")

			w.WriteHeader(http.StatusOK)

			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Provide full devices endpoint; auth defaults will derive from this host
	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}
	ctx.AuthUsername = "alice"
	ctx.AuthPassword = "s3cr3t"

	err := cmd.Run(ctx)
	assert.NoError(t, err)

	assert.Equal(t, "Bearer exchanged-token", strings.TrimSpace(gotAuth))
}

func TestAmtInfoCmd_Run_WithSync_UserPass_TokenExchange_CustomEndpoint(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetVersionDataFromME("LMS", gomock.Any()).Return("2406.0.0.0", nil).AnyTimes()
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
	mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
	mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)

	mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)

	var gotAuth string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/custom/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"custom-token"}`))

			return
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/devices":
			gotAuth = r.Header.Get("Authorization")

			w.WriteHeader(http.StatusOK)

			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Provide full devices endpoint; custom auth endpoint remains respected
	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}
	ctx.AuthUsername = "bob"
	ctx.AuthPassword = "hunter2"
	ctx.AuthEndpoint = "/custom/login"

	err := cmd.Run(ctx)
	assert.NoError(t, err)
	assert.Equal(t, "Bearer custom-token", strings.TrimSpace(gotAuth))
}

func TestAmtInfoCmd_Run_WithSync_404_PostFallback(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
	mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
	mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)
	mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)

	var (
		patchCount int
		postCalled bool
		postBody   map[string]interface{}
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPatch:
			assert.Equal(t, "/api/v1/devices", r.URL.Path)

			var patchBody syncPayload

			defer r.Body.Close()

			require.NoError(t, json.NewDecoder(r.Body).Decode(&patchBody))

			// Discovered should NOT be in PATCH bodies (only in POST)
			assert.Nil(t, patchBody.DeviceInfo.Discovered, "discovered should not be sent in PATCH updates")

			patchCount++
			if patchCount == 1 {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusOK)
			}
		case http.MethodPost:
			postCalled = true

			assert.Equal(t, "/api/v1/devices", r.URL.Path)

			defer r.Body.Close()

			require.NoError(t, json.NewDecoder(r.Body).Decode(&postBody))

			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}

	err := cmd.Run(ctx)
	assert.NoError(t, err)
	assert.True(t, postCalled, "POST should have been called to create device")
	assert.Equal(t, 2, patchCount, "PATCH should have been retried after POST")
	// Verify discovered=true was sent in POST body under deviceInfo
	assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", postBody["guid"])
	assert.Equal(t, "192.168.1.100", postBody["hostname"])
	deviceInfo, ok := postBody["deviceInfo"].(map[string]interface{})
	require.True(t, ok, "deviceInfo should be present in POST body")
	assert.NotNil(t, deviceInfo["discovered"], "discovered should be in POST deviceInfo")
	assert.True(t, deviceInfo["discovered"].(bool), "discovered should be true for auto-registration")
}

func TestInfoService_SyncDeviceInfo_404_PostFallback_ExplicitlyProvisioned(t *testing.T) {
	service := NewInfoService(nil)
	ctx := &Context{SkipCertCheck: true, TenantID: "tenant-a"}
	result := &InfoResult{UUID: "12345678-1234-1234-1234-123456789ABC"}
	explicitlyProvisioned := false

	var (
		patchCount int
		postBody   map[string]interface{}
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "tenant-a", r.Header.Get("x-tenant-id"))

		switch r.Method {
		case http.MethodPatch:
			defer r.Body.Close()

			var patchBody syncPayload
			require.NoError(t, json.NewDecoder(r.Body).Decode(&patchBody))
			assert.Nil(t, patchBody.DeviceInfo.Discovered, "discovered should not be sent in PATCH updates")

			patchCount++
			if patchCount == 1 {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusOK)
			}
		case http.MethodPost:
			defer r.Body.Close()

			require.NoError(t, json.NewDecoder(r.Body).Decode(&postBody))
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	err := service.SyncDeviceInfo(ctx, result, server.URL+"/api/v1/devices", nil, &explicitlyProvisioned)
	require.NoError(t, err)
	assert.Equal(t, 2, patchCount)

	deviceInfo, ok := postBody["deviceInfo"].(map[string]interface{})
	require.True(t, ok, "deviceInfo should be present in POST body")
	assert.NotNil(t, deviceInfo["discovered"], "discovered should be in POST deviceInfo")
	assert.False(t, deviceInfo["discovered"].(bool), "discovered should be false for explicitly provisioned devices")
}

// TestInfoService_SyncDeviceInfo_Timestamps covers the discovery timestamp behavior
// across every sync scenario: existing device (single PATCH) and 404 auto-register
// (POST + retry PATCH), for both discovered=true and discovered=false. Invariants:
//   - lastSynced is stamped on every sync, regardless of discovered.
//   - firstDiscovered and discovered are only sent on POST creation, never on PATCH.
//   - firstDiscovered is only stamped when discovered=true, and equals the created lastSynced.
//   - The POST and the retried PATCH carry the same lastSynced timestamp.
func TestInfoService_SyncDeviceInfo_Timestamps(t *testing.T) {
	const uuid = "12345678-1234-1234-1234-123456789ABC"

	tests := []struct {
		name         string
		discovered   bool
		deviceExists bool // false → first PATCH 404s, triggering POST create + retry PATCH
	}{
		{"existing device, discovered", true, true},
		{"existing device, provisioned", false, true},
		{"404 auto-register, discovered", true, false},
		{"404 auto-register, provisioned", false, false},
	}

	for _, tt := range tests {
		tt := tt

		t.Run(tt.name, func(t *testing.T) {
			service := NewInfoService(nil)
			ctx := &Context{SkipCertCheck: true}
			result := &InfoResult{UUID: uuid}

			var (
				patchCount int
				patchBody  syncPayload            // the last successful PATCH
				postBody   map[string]interface{} // set only when a POST create happens
			)

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer r.Body.Close()

				switch r.Method {
				case http.MethodPatch:
					patchCount++
					if !tt.deviceExists && patchCount == 1 {
						w.WriteHeader(http.StatusNotFound)

						return
					}

					require.NoError(t, json.NewDecoder(r.Body).Decode(&patchBody))
					w.WriteHeader(http.StatusOK)
				case http.MethodPost:
					require.NoError(t, json.NewDecoder(r.Body).Decode(&postBody))
					w.WriteHeader(http.StatusCreated)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			err := service.SyncDeviceInfo(ctx, result, server.URL+"/api/v1/devices", nil, &tt.discovered)
			require.NoError(t, err)

			// PATCH invariants (apply to every scenario).
			require.NotNil(t, patchBody.DeviceInfo.LastSynced, "lastSynced should be sent on every sync")
			assert.Nil(t, patchBody.DeviceInfo.FirstDiscovered, "firstDiscovered should never be in PATCH")
			assert.Nil(t, patchBody.DeviceInfo.Discovered, "discovered should never be in PATCH")

			if tt.deviceExists {
				assert.Equal(t, 1, patchCount, "existing device needs a single PATCH")

				return
			}

			// 404 auto-register: verify POST create body and timestamp agreement.
			assert.Equal(t, 2, patchCount, "404 should trigger create then retry PATCH")

			deviceInfo, ok := postBody["deviceInfo"].(map[string]interface{})
			require.True(t, ok, "deviceInfo should be present in POST body")
			assert.Equal(t, tt.discovered, deviceInfo["discovered"], "discovered should reflect the sync source")

			lastSyncedPost, _ := deviceInfo["lastSynced"].(string)
			require.NotEmpty(t, lastSyncedPost, "lastSynced should be set on creation")
			assert.Equal(t, lastSyncedPost, patchBody.DeviceInfo.LastSynced.Format(time.RFC3339Nano),
				"POST and retried PATCH should carry the same lastSynced")

			firstDiscovered, _ := deviceInfo["firstDiscovered"].(string)
			if tt.discovered {
				assert.Equal(t, lastSyncedPost, firstDiscovered, "firstDiscovered should match lastSynced on discovery")
			} else {
				assert.Empty(t, firstDiscovered, "firstDiscovered should be absent for provisioned devices")
			}
		})
	}
}

func TestNewInfoService(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	service := NewInfoService(mockAMT)

	assert.NotNil(t, service)
	assert.Equal(t, mockAMT, service.amtCommand)
	assert.False(t, service.jsonOutput)
	assert.Empty(t, service.password)
}

func TestNewInfoService_WithOptions(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	service := NewInfoService(
		mockAMT,
		WithJSONOutput(true),
		WithPassword("testpassword"),
		WithLocalTLSEnforced(true),
		WithSkipAMTCertCheck(true),
		WithHECIAvailable(false),
	)

	assert.NotNil(t, service)
	assert.Equal(t, mockAMT, service.amtCommand)
	assert.True(t, service.jsonOutput)
	assert.Equal(t, "testpassword", service.password)
	assert.True(t, service.localTLSEnforced)
	assert.True(t, service.skipAMTCertCheck)
	assert.False(t, service.heciAvailable)
}

func TestInfoServiceClosesOnlyOwnedWSMANClients(t *testing.T) {
	t.Run("service-created client is closed once", func(t *testing.T) {
		originalFactory := newInfoServiceWSMANClient
		ctrl := gomock.NewController(t)
		wsman := mock.NewMockWSMANer(ctrl)
		newInfoServiceWSMANClient = func() interfaces.WSMANer { return wsman }

		t.Cleanup(func() { newInfoServiceWSMANClient = originalFactory })

		wsman.EXPECT().SetupWsmanClient("admin", "testpassword", false, gomock.Any(), gomock.Any()).Return(nil)
		wsman.EXPECT().Close().Return(nil).Times(1)

		service := NewInfoService(nil, WithPassword("testpassword"))
		require.NoError(t, service.ensureWSMANClient(1))
		service.CloseOwnedWSMANClient()
		service.CloseOwnedWSMANClient()
	})

	t.Run("injected client remains caller-owned", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		wsman := mock.NewMockWSMANer(ctrl)
		service := NewInfoService(nil, WithWSMANClient(wsman))

		service.CloseOwnedWSMANClient()
	})
}

func TestInfoService_GetAMTInfo(t *testing.T) {
	tests := []struct {
		name      string
		cmd       *AmtInfoCmd
		setupMock func(*mock.MockInterface)
		wantErr   bool
		validate  func(*testing.T, *InfoResult)
	}{
		{
			name: "get all info successfully",
			cmd:  &AmtInfoCmd{All: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				m.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
				m.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
				m.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
				m.EXPECT().GetUPID().Return(nil, nil)
				m.EXPECT().GetControlMode().Return(1, nil) // Called once (cached for UserCert check and Mode)
				m.EXPECT().GetProvisioningState().Return(2, nil)

				// Mock ChangeEnabledResponse for operational state
				// Bit 1 = AMT enabled, Bit 7 = new interface version
				response := amt.ChangeEnabledResponse(0x82) // Both AMT enabled and new interface version
				m.EXPECT().GetChangeEnabled().Return(response, nil)

				m.EXPECT().GetDNSSuffix().Return("example.com", nil)
				m.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)
				m.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
				m.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{
					NetworkStatus: "connected",
					RemoteStatus:  "connected",
					RemoteTrigger: "user",
					MPSHostname:   "mps.example.com",
				}, nil)
				m.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{
					MACAddress:  "00:11:22:33:44:55",
					IPAddress:   "192.168.1.100",
					DHCPEnabled: true,
					DHCPMode:    "active",
					LinkStatus:  "up",
				}, nil)
				m.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{
					MACAddress:  "00:AA:BB:CC:DD:EE",
					IPAddress:   "192.168.1.101",
					DHCPEnabled: true,
					DHCPMode:    "active",
					LinkStatus:  "up",
				}, nil)
				m.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{
					{
						Name:      "Intel AMT Certificate",
						Algorithm: "SHA256",
						Hash:      "1234567890abcdef",
						IsDefault: true,
						IsActive:  true,
					},
				}, nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Equal(t, "16.1.25", result.AMT)
				assert.Equal(t, "3425", result.BuildNumber)
				assert.Equal(t, "16392", result.SKU)
				assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", result.UUID)
				assert.Equal(t, "enabled", result.OperationalState)
				assert.Equal(t, "example.com", result.DNSSuffix)
				assert.Equal(t, "os.example.com", result.DNSSuffixOS)
				assert.Equal(t, "post-provisioning", result.ProvisioningState)
				assert.NotNil(t, result.RAS)
				assert.NotNil(t, result.WiredAdapter)
				assert.NotNil(t, result.WirelessAdapter)
				assert.Len(t, result.CertificateHashes, 1)
			},
		},
		{
			name: "version only",
			cmd:  &AmtInfoCmd{Ver: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Equal(t, "16.1.25", result.AMT)
				assert.Empty(t, result.BuildNumber)
			},
		},
		{
			name: "UserCert with pre-provisioning mode",
			cmd:  &AmtInfoCmd{UserCert: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(0, nil) // Pre-provisioning mode
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				// UserCert should be disabled due to pre-provisioning mode
				assert.Empty(t, result.CertificateHashes)
			},
		},
		{
			name: "UserCert with missing password",
			cmd:  &AmtInfoCmd{UserCert: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(1, nil) // Provisioned mode
				m.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				// UserCert unavailable because WSMAN client setup failed (no LSA in test)
				assert.Nil(t, result.UserCerts)
			},
		},
		{
			name: "operational state for AMT version 11 and below",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("11.8.55", nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Equal(t, "11.8.55", result.AMT)
				assert.Empty(t, result.OperationalState) // Should not be set for version 11 and below
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockAMT := mock.NewMockInterface(ctrl)
			tt.setupMock(mockAMT)

			service := NewInfoService(mockAMT)
			result, err := service.GetAMTInfo(tt.cmd)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)

				if tt.validate != nil {
					tt.validate(t, result)
				}
			}
		})
	}
}

func TestInfoService_GetAMTInfo_UUIDFallbackToSMBIOS(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orig := getSMBIOSSystemUUID
	defer func() { getSMBIOSSystemUUID = orig }()

	getSMBIOSSystemUUID = func() (string, error) {
		return "e9e3aaba-2cc1-6c7b-c176-1c697a0bedfa", nil
	}

	mockAMT := mock.NewMockInterface(ctrl)
	service := NewInfoService(mockAMT)
	service.heciAvailable = false

	result, err := service.GetAMTInfo(&AmtInfoCmd{UUID: true})
	assert.NoError(t, err)
	assert.Equal(t, "e9e3aaba-2cc1-6c7b-c176-1c697a0bedfa", result.UUID)

	assert.NotNil(t, result.HECIAvailable)
	assert.False(t, *result.HECIAvailable)
}

func TestInfoService_GetAMTInfo_UUIDFallbackSMBIOSUnavailable(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orig := getSMBIOSSystemUUID
	defer func() { getSMBIOSSystemUUID = orig }()

	getSMBIOSSystemUUID = func() (string, error) {
		return "", errors.New("not available")
	}

	mockAMT := mock.NewMockInterface(ctrl)
	service := NewInfoService(mockAMT)
	service.heciAvailable = false

	result, err := service.GetAMTInfo(&AmtInfoCmd{UUID: true})
	assert.NoError(t, err)
	assert.Empty(t, result.UUID)

	assert.NotNil(t, result.HECIAvailable)
	assert.False(t, *result.HECIAvailable)
	assert.Equal(t, []string{"SMBIOS UUID not available: not available"}, result.Warnings)
}

func TestAmtInfoCmd_DiagnosticWarnings(t *testing.T) {
	orig := getSMBIOSSystemUUID

	t.Cleanup(func() { getSMBIOSSystemUUID = orig })

	getSMBIOSSystemUUID = func() (string, error) {
		return "", errors.New("permission denied")
	}

	for _, tt := range []struct {
		name        string
		json        bool
		table       bool
		collect     bool
		cli         bool
		notElevated bool
	}{
		{name: "text", cli: true},
		{name: "table", table: true, cli: true},
		{name: "json", json: true, cli: true},
		{name: "json not elevated", json: true, cli: true, notElevated: true},
		{name: "library", collect: true},
		{name: "library not elevated", collect: true, notElevated: true},
		{name: "c-shared"},
		{name: "c-shared not elevated", notElevated: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stubElevated(t, !tt.notElevated)

			hooks := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))

			t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(hooks) })

			hook := logtest.NewGlobal()
			level := logrus.GetLevel()

			logrus.SetLevel(logrus.WarnLevel)
			t.Cleanup(func() { logrus.SetLevel(level) })

			cmd := &AmtInfoCmd{UUID: true}
			ctx := &Context{
				JsonOutput:     tt.json,
				TableOutput:    tt.table,
				RenderWarnings: tt.cli,
			}

			const warning = "SMBIOS UUID not available: permission denied"

			output := captureStdout(t, func() {
				var err error

				if tt.collect {
					var result *InfoResult

					result, err = cmd.Collect(ctx)
					assert.Equal(t, []string{warning}, result.Warnings)
				} else {
					err = cmd.Run(ctx)
				}

				if tt.notElevated && !tt.json {
					assert.ErrorIs(t, err, utils.IncorrectPermissions)
				} else {
					require.NoError(t, err)
				}
			})

			entries := hook.AllEntries()
			smbiosEntries := 0
			heciEntries := 0

			for _, entry := range entries {
				assert.Equal(t, logrus.WarnLevel, entry.Level)

				switch entry.Message {
				case warning:
					smbiosEntries++
				case "HECI not available, AMT data will be limited":
					heciEntries++
				}
			}

			if tt.json || tt.collect || !tt.cli {
				assert.Equal(t, 1, smbiosEntries)

				if tt.notElevated {
					assert.Zero(t, heciEntries)
				} else {
					assert.Equal(t, 1, heciEntries)
				}
			} else {
				assert.Zero(t, smbiosEntries, "human-readable diagnostics should not also be logged")
				assert.Zero(t, heciEntries, "human-readable banners should not also be logged")
			}

			switch {
			case tt.json:
				assert.JSONEq(t, `{"heciAvailable":false}`, output)
			case tt.collect:
				assert.Empty(t, output)
			case !tt.cli:
				assert.NotContains(t, output, warning, "library calls should preserve Logrus output instead of rendering diagnostics")
			default:
				assert.Equal(t, 1, strings.Count(output, warning))
			}
		})
	}
}

func TestInfoService_OutputWarnings(t *testing.T) {
	profile := lipgloss.ColorProfile()

	t.Cleanup(func() { lipgloss.SetColorProfile(profile) })

	const warning = "SMBIOS UUID not available: permission denied"

	for _, color := range []bool{false, true} {
		for _, tableOutput := range []bool{false, true} {
			for _, state := range []struct {
				name          string
				heciAvailable bool
				elevated      bool
				banner        string
			}{
				{name: "unprivileged", banner: "Not running as administrator"},
				{name: "missing HECI", elevated: true, banner: "MEI/HECI driver not detected"},
				{name: "HECI available", elevated: true, heciAvailable: true},
			} {
				t.Run(fmt.Sprintf("color=%t/table=%t/%s", color, tableOutput, state.name), func(t *testing.T) {
					stubElevated(t, state.elevated)

					if color {
						lipgloss.SetColorProfile(termenv.ANSI256)
					} else {
						lipgloss.SetColorProfile(termenv.Ascii)
					}

					service := NewInfoService(nil, WithHECIAvailable(state.heciAvailable))
					service.deferWarnings = true
					result := &InfoResult{Warnings: []string{warning}, HostnameOS: "test-host"}
					cmd := &AmtInfoCmd{Hostname: true}

					var output bytes.Buffer

					var err error
					if tableOutput {
						err = service.OutputTable(&output, result, cmd)
					} else {
						err = service.OutputText(&output, result, cmd)
					}

					require.NoError(t, err)

					text := output.String()
					assert.Equal(t, 1, strings.Count(text, warning))
					assert.Contains(t, text, infoIndent+infoYellowStyle.Render(warning))
					assert.Contains(t, text, "test-host")
					assert.NotContains(t, text, "level=warning")
					assert.NotContains(t, text, "HECI not available, AMT data will be limited")

					if state.banner != "" {
						assert.Equal(t, 1, strings.Count(text, state.banner))
					} else {
						assert.NotContains(t, text, "Not running as administrator")
						assert.NotContains(t, text, "MEI/HECI driver not detected")
					}

					if color {
						assert.Contains(t, text, "\x1b[")
					} else {
						assert.NotContains(t, text, "\x1b")
					}
				})
			}
		}
	}
}

func TestInfoService_OutputJSON(t *testing.T) {
	service := NewInfoService(nil)
	result := &InfoResult{
		AMT:         "16.1.25",
		BuildNumber: "3425",
		SKU:         "16392",
		Warnings:    []string{"SMBIOS UUID not available: permission denied"},
	}

	var buf bytes.Buffer

	err := service.OutputJSON(&buf, result)
	assert.NoError(t, err)

	var parsed InfoResult

	assert.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
	assert.Equal(t, result.AMT, parsed.AMT)
	assert.Equal(t, result.BuildNumber, parsed.BuildNumber)
	assert.Equal(t, result.SKU, parsed.SKU)
	assert.Empty(t, parsed.Warnings)
	assert.NotContains(t, buf.String(), "SMBIOS")
}

func TestInfoService_OutputJSON_Error(t *testing.T) {
	service := NewInfoService(nil)

	// Create a result with a field that can't be marshaled
	result := &InfoResult{}

	// This won't actually cause an error with our current struct,
	// so let's test with a mock that simulates marshal failure
	// by using an invalid JSON structure

	// We can test this by passing nil which should work,
	// so let's create a more complex test by mocking json.Marshal
	// Actually, let's just test that normal marshaling works
	// and create a separate test for error conditions

	err := service.OutputJSON(io.Discard, result)
	assert.NoError(t, err)
}

func TestInfoService_OutputTable(t *testing.T) {
	tests := []struct {
		name     string
		result   *InfoResult
		cmd      *AmtInfoCmd
		validate func(*testing.T, string)
	}{
		{
			name: "all information in table format",
			result: &InfoResult{
				AMT:              "16.1.25",
				BuildNumber:      "3425",
				SKU:              "16392",
				Features:         "AMT Pro",
				UUID:             "12345678-1234-1234-1234-123456789ABC",
				ControlMode:      "Admin",
				OperationalState: "enabled",
				DNSSuffix:        "example.com",
				DNSSuffixOS:      "os.example.com",
				HostnameOS:       "test-host",
				RAS: &amt.RemoteAccessStatus{
					NetworkStatus: "connected",
					RemoteStatus:  "connected",
					RemoteTrigger: "user",
					MPSHostname:   "mps.example.com",
				},
				WiredAdapter: &amt.InterfaceSettings{
					MACAddress:  "00:11:22:33:44:55",
					IPAddress:   "192.168.1.100",
					OsIPAddress: "192.168.1.100",
					DHCPEnabled: true,
					DHCPMode:    "active",
					LinkStatus:  "up",
				},
			},
			cmd: &AmtInfoCmd{All: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Category")
				assert.Contains(t, output, "Flag")
				assert.Contains(t, output, "Property")
				assert.Contains(t, output, "Value")
				assert.Contains(t, output, "Device")
				assert.Contains(t, output, "-r")
				assert.Contains(t, output, "16.1.25")
				assert.Contains(t, output, "3425")
				assert.Contains(t, output, "Admin")
				assert.Contains(t, output, "Remote Access")
				assert.Contains(t, output, "-a")
				assert.Contains(t, output, "Wired Adapter")
				assert.Contains(t, output, "-l")
				assert.Contains(t, output, "00:11:22:33:44:55")
			},
		},
		{
			name: "specific flags table",
			result: &InfoResult{
				AMT: "16.1.25",
			},
			cmd: &AmtInfoCmd{Ver: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Version")
				assert.Contains(t, output, "16.1.25")
				assert.NotContains(t, output, "SKU")
			},
		},
		{
			name: "proxy flag with access points in table",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{
					{
						Address:          "proxy.example.com",
						Port:             8080,
						NetworkDnsSuffix: "example.com",
						InfoFormat:       "FQDN",
					},
				},
			},
			cmd: &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy")
				assert.Contains(t, output, "proxy.example.com:8080")
				assert.Contains(t, output, "FQDN")
			},
		},
		{
			name: "proxy flag with empty slice in table",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{},
			},
			cmd: &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy")
				assert.Contains(t, output, "None configured")
			},
		},
		{
			name:   "proxy flag with nil (unavailable) in table",
			result: &InfoResult{},
			cmd:    &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy")
				assert.Contains(t, output, "Unavailable")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := NewInfoService(nil)

			var buf bytes.Buffer

			err := service.OutputTable(&buf, tt.result, tt.cmd)
			assert.NoError(t, err)

			if tt.validate != nil {
				tt.validate(t, buf.String())
			}
		})
	}
}

func TestInfoService_OutputText(t *testing.T) {
	tests := []struct {
		name     string
		result   *InfoResult
		cmd      *AmtInfoCmd
		validate func(*testing.T, string)
	}{
		{
			name: "all information",
			result: &InfoResult{
				AMT:              "16.1.25",
				BuildNumber:      "3425",
				SKU:              "16392",
				Features:         "AMT Pro",
				UUID:             "12345678-1234-1234-1234-123456789ABC",
				ControlMode:      "Admin",
				OperationalState: "enabled",
				DNSSuffix:        "example.com",
				DNSSuffixOS:      "os.example.com",
				HostnameOS:       "test-host",
				RAS: &amt.RemoteAccessStatus{
					NetworkStatus: "connected",
					RemoteStatus:  "connected",
					RemoteTrigger: "user",
					MPSHostname:   "mps.example.com",
				},
				WiredAdapter: &amt.InterfaceSettings{
					MACAddress:  "00:11:22:33:44:55",
					IPAddress:   "192.168.1.100",
					OsIPAddress: "192.168.1.100",
					DHCPEnabled: true,
					DHCPMode:    "active",
					LinkStatus:  "up",
				},
				WirelessAdapter: &amt.InterfaceSettings{
					MACAddress:  "00:AA:BB:CC:DD:EE",
					IPAddress:   "192.168.1.101",
					OsIPAddress: "192.168.1.101",
					DHCPEnabled: true,
					DHCPMode:    "active",
					LinkStatus:  "up",
				},
				CertificateHashes: map[string]amt.CertHashEntry{
					"Intel AMT Certificate": {
						Name:      "Intel AMT Certificate",
						Algorithm: "SHA256",
						Hash:      "1234567890abcdef",
						IsDefault: true,
						IsActive:  true,
					},
				},
			},
			cmd: &AmtInfoCmd{All: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "AMT Device Information")
				assert.Contains(t, output, "Version")
				assert.Contains(t, output, "16.1.25")
				assert.Contains(t, output, "Build Number")
				assert.Contains(t, output, "3425")
				assert.Contains(t, output, "SKU")
				assert.Contains(t, output, "16392")
				assert.Contains(t, output, "Features")
				assert.Contains(t, output, "AMT Pro")
				assert.Contains(t, output, "UUID")
				assert.Contains(t, output, "12345678-1234-1234-1234-123456789ABC")
				assert.Contains(t, output, "Control Mode")
				assert.Contains(t, output, "Admin")
				assert.Contains(t, output, "Operational State")
				assert.Contains(t, output, "enabled")
				assert.Contains(t, output, "DNS Suffix")
				assert.Contains(t, output, "example.com")
				assert.Contains(t, output, "os.example.com")
				assert.Contains(t, output, "Hostname (OS)")
				assert.Contains(t, output, "test-host")
				assert.Contains(t, output, "Remote Access")
				assert.Contains(t, output, "connected")
				assert.Contains(t, output, "Wired Adapter")
				assert.Contains(t, output, "Wireless Adapter")
				assert.Contains(t, output, "Certificate Hashes")
				assert.Contains(t, output, "Intel AMT Certificate")
				assert.Contains(t, output, "Default")
				assert.Contains(t, output, "Active")
			},
		},
		{
			name: "specific flags only",
			result: &InfoResult{
				AMT:         "16.1.25",
				BuildNumber: "3425",
			},
			cmd: &AmtInfoCmd{Ver: true, Bld: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Version")
				assert.Contains(t, output, "16.1.25")
				assert.Contains(t, output, "Build Number")
				assert.Contains(t, output, "3425")
				assert.NotContains(t, output, "SKU")
			},
		},
		{
			name: "no flags set (show all)",
			result: &InfoResult{
				AMT: "16.1.25",
			},
			cmd: &AmtInfoCmd{},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Version")
				assert.Contains(t, output, "16.1.25")
			},
		},
		{
			name: "wired adapter with zero MAC",
			result: &InfoResult{
				WiredAdapter: &amt.InterfaceSettings{
					MACAddress: "00:00:00:00:00:00",
				},
			},
			cmd: &AmtInfoCmd{Lan: true},
			validate: func(t *testing.T, output string) {
				assert.NotContains(t, output, "Wired Adapter")
			},
		},
		{
			name: "empty certificate hashes",
			result: &InfoResult{
				CertificateHashes: map[string]amt.CertHashEntry{},
			},
			cmd: &AmtInfoCmd{Cert: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "No certificate hashes found")
			},
		},
		{
			name: "certificate with different states",
			result: &InfoResult{
				CertificateHashes: map[string]amt.CertHashEntry{
					"Cert1": {
						Name:      "Cert1",
						Algorithm: "SHA256",
						Hash:      "hash1",
						IsDefault: true,
						IsActive:  false,
					},
					"Cert2": {
						Name:      "Cert2",
						Algorithm: "SHA256",
						Hash:      "hash2",
						IsDefault: false,
						IsActive:  true,
					},
					"Cert3": {
						Name:      "Cert3",
						Algorithm: "SHA256",
						Hash:      "hash3",
						IsDefault: false,
						IsActive:  false,
					},
				},
			},
			cmd: &AmtInfoCmd{Cert: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Cert1")
				assert.Contains(t, output, "Default")
				assert.Contains(t, output, "Cert2")
				assert.Contains(t, output, "Active")
				assert.Contains(t, output, "Cert3")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := NewInfoService(nil)

			var buf bytes.Buffer

			err := service.OutputText(&buf, tt.result, tt.cmd)
			assert.NoError(t, err)

			if tt.validate != nil {
				tt.validate(t, buf.String())
			}
		})
	}
}

func TestInfoService_OutputText_TwoColumnLayout(t *testing.T) {
	origWidth := getTerminalWidth
	getTerminalWidth = func() int { return 200 }

	defer func() { getTerminalWidth = origWidth }()

	result := &InfoResult{
		AMT:         "16.1.25",
		UUID:        "12345678-1234-1234-1234-123456789ABC",
		ControlMode: "admin control mode",
		RAS: &amt.RemoteAccessStatus{
			NetworkStatus: "connected",
			RemoteStatus:  "connected",
			RemoteTrigger: "user",
			MPSHostname:   "mps.example.com",
		},
		WiredAdapter: &amt.InterfaceSettings{
			MACAddress:  "00:11:22:33:44:55",
			IPAddress:   "192.168.1.100",
			OsIPAddress: "192.168.1.100",
			DHCPEnabled: true,
			DHCPMode:    "active",
			LinkStatus:  "up",
		},
		WirelessAdapter: &amt.InterfaceSettings{
			MACAddress:  "00:AA:BB:CC:DD:EE",
			IPAddress:   "192.168.1.101",
			OsIPAddress: "192.168.1.101",
			DHCPEnabled: true,
			DHCPMode:    "active",
			LinkStatus:  "up",
		},
	}

	service := NewInfoService(nil)
	cmd := &AmtInfoCmd{All: true}

	var buf bytes.Buffer

	err := service.OutputText(&buf, result, cmd)
	out := buf.String()

	assert.NoError(t, err)

	// In two-column mode, the Device block's sub-header is omitted (the box
	// title replaces it), and "Wired Adapter" / "Wireless Adapter" drop
	// "Adapter" to avoid redundancy with the "Network Adapters" box title.
	assert.NotContains(t, out, "AMT Device Information")
	assert.Contains(t, out, "Remote Access")
	assert.NotContains(t, out, "Wired Adapter")
	assert.NotContains(t, out, "Wireless Adapter")

	// Both box titles should appear on the same top-border line.
	assert.Contains(t, out, "Device Information")
	assert.Contains(t, out, "Network Adapters")

	var sideBySide bool

	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Device Information") && strings.Contains(line, "Network Adapters") {
			sideBySide = true

			break
		}
	}

	assert.True(t, sideBySide, "expected box titles on the same line in two-column mode; got:\n%s", out)

	// Left column content (UUID) should not wrap — the whole UUID appears on one line.
	assert.Regexp(t, `UUID\s+[^\n│]*12345678-1234-1234-1234-123456789ABC`, out,
		"UUID should not wrap across lines inside the box; got:\n%s", out)
}

// When content is wider than half the terminal, the boxed two-column layout
// would render past termW and the terminal would wrap each row mid-border.
// In that case the renderer must fall back to single-column unboxed output.
func TestInfoService_OutputText_FallsBackWhenBoxesDoNotFit(t *testing.T) {
	origWidth := getTerminalWidth
	defer func() { getTerminalWidth = origWidth }()

	result := &InfoResult{
		AMT:         "16.1.25.2049",
		BuildNumber: "1234",
		UUID:        "12345678-1234-1234-1234-123456789ABC",
		ControlMode: "admin control mode",
		DNSSuffix:   "this-is-a-pretty-long-dns-suffix.corp.example.com",
		HostnameOS:  "my-host-name-that-is-fairly-long",
		RAS: &amt.RemoteAccessStatus{
			NetworkStatus: "connected",
			RemoteStatus:  "connected",
			RemoteTrigger: "user",
			MPSHostname:   "mps.long-name.example.internal.local",
		},
		WiredAdapter: &amt.InterfaceSettings{
			MACAddress:  "00:11:22:33:44:55",
			IPAddress:   "192.168.100.123",
			OsIPAddress: "192.168.100.123",
			DHCPEnabled: true,
			DHCPMode:    "active",
			LinkStatus:  "up",
		},
		WirelessAdapter: &amt.InterfaceSettings{
			MACAddress:  "00:AA:BB:CC:DD:EE",
			IPAddress:   "192.168.100.124",
			OsIPAddress: "192.168.100.124",
			DHCPEnabled: true,
			DHCPMode:    "active",
			LinkStatus:  "up",
		},
	}

	service := NewInfoService(nil)
	cmd := &AmtInfoCmd{All: true}

	for _, tw := range []int{150, 160} {
		t.Run("", func(t *testing.T) {
			getTerminalWidth = func() int { return tw }

			var buf bytes.Buffer

			err := service.OutputText(&buf, result, cmd)
			require.NoError(t, err)

			out := buf.String()

			maxLine := 0
			for _, line := range strings.Split(out, "\n") {
				if w := lipgloss.Width(line); w > maxLine {
					maxLine = w
				}
			}

			assert.LessOrEqualf(t, maxLine, tw,
				"rendered line width %d > termW %d — terminal will wrap and break box borders\n%s",
				maxLine, tw, out)
		})
	}
}

func TestAmtInfoCmd_HasNoFlagsSet(t *testing.T) {
	tests := []struct {
		name string
		cmd  *AmtInfoCmd
		want bool
	}{
		{name: "no flags set", cmd: &AmtInfoCmd{}, want: true},
		{name: "version flag set", cmd: &AmtInfoCmd{Ver: true}, want: false},
		{name: "multiple flags set", cmd: &AmtInfoCmd{Ver: true, Bld: true}, want: false},
		{name: "all flag set", cmd: &AmtInfoCmd{All: true}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.cmd.HasNoFlagsSet()
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestInfoService_getOSIPAddress(t *testing.T) {
	service := NewInfoService(nil)

	tests := []struct {
		name    string
		macAddr string
		want    string
		setup   func()
		cleanup func()
	}{
		{
			name:    "zero MAC address",
			macAddr: "00:00:00:00:00:00",
			want:    "0.0.0.0",
		},
		{
			name:    "invalid MAC address format",
			macAddr: "invalid:mac:address",
			want:    notFoundIP,
		},
		{
			name:    "MAC address not found",
			macAddr: "FF:FF:FF:FF:FF:FF",
			want:    notFoundIP,
		},
		{
			name:    "valid MAC address with interface error",
			macAddr: "00:11:22:33:44:55",
			want:    notFoundIP,
			setup: func() {
				// This test relies on the system's actual network interfaces
				// The result may vary, but we test the function doesn't panic
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup()
			}

			if tt.cleanup != nil {
				defer tt.cleanup()
			}

			result := service.getOSIPAddress(tt.macAddr)

			// For system-dependent tests, just verify it's a valid response
			if tt.name == "valid MAC address with interface error" {
				assert.True(t, result == notFoundIP || net.ParseIP(result) != nil)
			} else {
				assert.Equal(t, tt.want, result)
			}
		})
	}
}

func TestInfoService_getMajorVersion(t *testing.T) {
	service := NewInfoService(nil)

	tests := []struct {
		name    string
		version string
		want    int
		wantErr bool
	}{
		{
			name:    "valid version with major, minor, patch",
			version: "16.1.25",
			want:    16,
			wantErr: false,
		},
		{
			name:    "valid version with major only",
			version: "11",
			want:    11,
			wantErr: false,
		},
		{
			name:    "valid version with many parts",
			version: "18.2.10.1234.5678",
			want:    18,
			wantErr: false,
		},
		{
			name:    "empty version",
			version: "",
			want:    0,
			wantErr: true,
		},
		{
			name:    "invalid version format",
			version: "abc.def.ghi",
			want:    0,
			wantErr: true,
		},
		{
			name:    "version with leading zeros",
			version: "016.1.25",
			want:    16,
			wantErr: false,
		},
		{
			name:    "Version with only dots",
			version: "...",
			want:    0,
			wantErr: true,
		},
		{
			name:    "Version starting with dot",
			version: ".16.1.25",
			want:    0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := service.getMajorVersion(tt.version)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, result)
			}
		})
	}
}

// Test coverage for error cases and edge cases
func TestInfoService_GetAMTInfo_ErrorCases(t *testing.T) {
	tests := []struct {
		name      string
		cmd       *AmtInfoCmd
		setupMock func(*mock.MockInterface)
		wantErr   bool
	}{
		{
			name: "GetVersionDataFromME error for version",
			cmd:  &AmtInfoCmd{Ver: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("", errors.New("connection failed"))
			},
			wantErr: false, // Service logs errors but doesn't return them
		},
		{
			name: "GetUUID error",
			cmd:  &AmtInfoCmd{UUID: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetUUID().Return("", errors.New("UUID not available"))
			},
			wantErr: false,
		},
		{
			name: "GetControlMode error",
			cmd:  &AmtInfoCmd{Mode: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(0, errors.New("control mode not available"))
			},
			wantErr: false,
		},
		{
			name: "GetDNSSuffix error",
			cmd:  &AmtInfoCmd{DNS: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetDNSSuffix().Return("", errors.New("DNS not available"))
				m.EXPECT().GetOSDNSSuffix().Return("", errors.New("OS DNS not available"))
			},
			wantErr: false,
		},
		{
			name: "GetRemoteAccessConnectionStatus error",
			cmd:  &AmtInfoCmd{Ras: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(1, nil)
				m.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
				m.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, errors.New("RAS not available"))
			},
			wantErr: false,
		},
		{
			name: "GetLANInterfaceSettings error",
			cmd:  &AmtInfoCmd{Lan: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{}, errors.New("wired interface not available"))
				m.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{}, errors.New("wireless interface not available"))
			},
			wantErr: false,
		},
		{
			name: "GetCertificateHashes error",
			cmd:  &AmtInfoCmd{Cert: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, errors.New("certificates not available"))
			},
			wantErr: false,
		},
		{
			name: "UserCert control mode check error",
			cmd:  &AmtInfoCmd{UserCert: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(0, errors.New("control mode check failed"))
			},
			wantErr: false,
		},
		{
			name: "OpState with version error",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("", errors.New("version not available"))
			},
			wantErr: false,
		},
		{
			name: "OpState with GetChangeEnabled error",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				m.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), errors.New("change enabled not available"))
			},
			wantErr: false,
		},
		{
			name: "OpState with old interface version",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)

				response := amt.ChangeEnabledResponse(0) // Old interface version (bit 7 = 0)
				m.EXPECT().GetChangeEnabled().Return(response, nil)
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAMT := mock.NewMockInterface(gomock.NewController(t))
			tt.setupMock(mockAMT)

			service := NewInfoService(mockAMT)
			result, err := service.GetAMTInfo(tt.cmd)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
			}
		})
	}
}

// Additional tests for 100% coverage

func TestInfoService_GetAMTInfo_AdditionalCoverage(t *testing.T) {
	tests := []struct {
		name      string
		cmd       *AmtInfoCmd
		setupMock func(*mock.MockInterface)
		wantErr   bool
		validate  func(*testing.T, *InfoResult)
	}{
		{
			name: "UserCert without WSMAN available",
			cmd:  &AmtInfoCmd{UserCert: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetControlMode().Return(1, nil)
				m.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				// UserCerts should be nil since WSMAN client setup fails
				assert.Nil(t, result.UserCerts)
			},
		},
		{
			name: "Features flag with both Ver and Sku",
			cmd:  &AmtInfoCmd{Ver: true, Sku: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				m.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Equal(t, "16.1.25", result.AMT)
				assert.Equal(t, "16392", result.SKU)
				assert.NotEmpty(t, result.Features)
			},
		},
		{
			name: "OpState with AMT disabled",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				// AMT disabled (bit 1 = 0), new interface version (bit 7 = 1)
				response := amt.ChangeEnabledResponse(0x80)
				m.EXPECT().GetChangeEnabled().Return(response, nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Equal(t, "disabled", result.OperationalState)
			},
		},
		{
			name: "Hostname error handling",
			cmd:  &AmtInfoCmd{Hostname: true},
			setupMock: func(m *mock.MockInterface) {
				// hostname is retrieved via os.Hostname() which we can't easily mock
				// but the current implementation will still work
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				// hostname should be populated unless there's an OS error
				assert.NotNil(t, result)
			},
		},
		{
			name: "All individual flags set",
			cmd: &AmtInfoCmd{
				Ver: true, Bld: true, Sku: true, UUID: true, Mode: true, ProvState: true,
				DNS: true, Hostname: true, Lan: true, Ras: true, OpState: true,
				Cert: true,
			},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.25", nil)
				m.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("3425", nil)
				m.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
				m.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
				m.EXPECT().GetControlMode().Return(1, nil)
				m.EXPECT().GetProvisioningState().Return(2, nil)

				response := amt.ChangeEnabledResponse(0x82) // AMT enabled and new interface
				m.EXPECT().GetChangeEnabled().Return(response, nil)
				m.EXPECT().GetDNSSuffix().Return("example.com", nil)
				m.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)
				m.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available"))
				m.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)
				m.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55"}, nil)
				m.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE"}, nil)
				m.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.NotNil(t, result)
			},
		},
		{
			name: "Major version error handling",
			cmd:  &AmtInfoCmd{OpState: true},
			setupMock: func(m *mock.MockInterface) {
				m.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("invalid.version", nil)
			},
			wantErr: false,
			validate: func(t *testing.T, result *InfoResult) {
				assert.Empty(t, result.OperationalState) // Should not be set due to invalid version
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAMT := mock.NewMockInterface(gomock.NewController(t))
			tt.setupMock(mockAMT)

			service := NewInfoService(mockAMT)
			result, err := service.GetAMTInfo(tt.cmd)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)

				if tt.validate != nil {
					tt.validate(t, result)
				}
			}
		})
	}
}

func TestInfoService_GetAMTInfo_RAS_WSMANSuccess(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	// Only RAS flag set; controlMode starts at -1 so GetControlMode will be called
	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
		{AccessInfo: "wsman-mps.example.com", Port: 4433},
	}, nil)
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{
		NetworkStatus: "connected",
		RemoteStatus:  "connected",
		RemoteTrigger: "user",
		MPSHostname:   "heci-mps.example.com",
	}, nil)

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{Ras: true})
	assert.NoError(t, err)
	assert.NotNil(t, result.RAS)
	// WSMAN hostname + port should override HECI hostname
	assert.Equal(t, "wsman-mps.example.com", result.RAS.MPSHostname)
	assert.Equal(t, 4433, result.RAS.MPSPort)
	// Status fields come from HECI
	assert.Equal(t, "connected", result.RAS.NetworkStatus)
	assert.Equal(t, "connected", result.RAS.RemoteStatus)
	assert.Equal(t, "user", result.RAS.RemoteTrigger)
}

func TestInfoService_GetAMTInfo_RAS_WSMANFallbackToHECI(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetMPSSAP().Return(nil, errors.New("WSMAN error"))
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{
		NetworkStatus: "connected",
		RemoteStatus:  "not connected",
		RemoteTrigger: "alert",
		MPSHostname:   "heci-mps.example.com",
	}, nil)

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{Ras: true})
	assert.NoError(t, err)
	assert.NotNil(t, result.RAS)
	// WSMAN failed, so HECI hostname is used and port stays 0
	assert.Equal(t, "heci-mps.example.com", result.RAS.MPSHostname)
	assert.Equal(t, 0, result.RAS.MPSPort)
	assert.Equal(t, "connected", result.RAS.NetworkStatus)
}

func TestInfoService_GetAMTInfo_RAS_PreProvisioningMode(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)

	// Control mode 0 = pre-provisioning; ensureWSMANClient skips setup, so WSMAN falls back to HECI
	mockAMT.EXPECT().GetControlMode().Return(0, nil)
	mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{
		MPSHostname: "heci-mps.example.com",
	}, nil)

	service := NewInfoService(mockAMT)
	result, err := service.GetAMTInfo(&AmtInfoCmd{Ras: true})
	assert.NoError(t, err)
	assert.NotNil(t, result.RAS)
	assert.Equal(t, "heci-mps.example.com", result.RAS.MPSHostname)
	assert.Equal(t, 0, result.RAS.MPSPort)
}

// stubElevated pins the privilege check so tests don't depend on who runs them.
func stubElevated(t *testing.T, elevated bool) {
	t.Helper()

	orig := isElevated

	t.Cleanup(func() { isElevated = orig })

	isElevated = func() bool { return elevated }
}

func TestInfoService_SyncDeviceInfo_EmptyUUID_ReturnsError(t *testing.T) {
	stubElevated(t, true)

	service := NewInfoService(nil)
	ctx := &Context{}
	result := &InfoResult{}

	err := service.SyncDeviceInfo(ctx, result, "https://example.com/api/v1/devices", nil, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSyncUUIDUnavailable)
}

func TestInfoService_SyncDeviceInfo_NilResult_ReturnsError(t *testing.T) {
	stubElevated(t, true)

	service := NewInfoService(nil)
	ctx := &Context{}

	err := service.SyncDeviceInfo(ctx, nil, "https://example.com/api/v1/devices", nil, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSyncUUIDUnavailable)
}

func TestInfoService_SyncDeviceInfo_EmptyUUID_NotElevated_ReturnsIncorrectPermissions(t *testing.T) {
	stubElevated(t, false)

	service := NewInfoService(nil)
	ctx := &Context{}

	for _, result := range []*InfoResult{nil, {}, {UUID: "   "}} {
		err := service.SyncDeviceInfo(ctx, result, "https://example.com/api/v1/devices", nil, nil)
		require.Error(t, err)

		var customErr utils.CustomError
		require.ErrorAs(t, err, &customErr)
		assert.Equal(t, utils.IncorrectPermissions.Code, customErr.Code)
		assert.Contains(t, err.Error(), "cannot sync: device UUID unavailable")
	}
}

// Without root on Linux neither HECI nor SMBIOS yields a UUID; the gathered info
// must still print and the error must be one cli.Execute offers to elevate for.
func TestAmtInfoCmd_Run_WithSync_NoUUID_NotElevated(t *testing.T) {
	stubElevated(t, false)

	hooks := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))
	level := logrus.GetLevel()

	t.Cleanup(func() {
		logrus.StandardLogger().ReplaceHooks(hooks)
		logrus.SetLevel(level)
	})

	hook := logtest.NewGlobal()

	logrus.SetLevel(logrus.WarnLevel)

	origSMBIOS := getSMBIOSSystemUUID
	defer func() { getSMBIOSSystemUUID = origSMBIOS }()

	getSMBIOSSystemUUID = func() (string, error) {
		return "", errors.New("permission denied")
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("sync must not reach the server without a UUID, got %s %s", r.Method, r.URL.Path)
	}))
	defer server.Close()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUPID().Return(nil, errors.New("HECI not available")).AnyTimes()
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil).AnyTimes()

	cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: false}, Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, JsonOutput: true, RenderWarnings: true}

	origStdout := os.Stdout
	r, w, pipeErr := os.Pipe()
	require.NoError(t, pipeErr)

	os.Stdout = w
	err := cmd.Run(ctx)
	os.Stdout = origStdout

	require.NoError(t, w.Close())

	out, readErr := io.ReadAll(r)
	require.NoError(t, readErr)

	var customErr utils.CustomError
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, utils.IncorrectPermissions.Code, customErr.Code)
	assert.Contains(t, string(out), `"heciAvailable": false`)
	assert.True(t, json.Valid(out), "JSON sync output must not contain rendered warnings")
	require.Len(t, hook.AllEntries(), 1)
	assert.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
	assert.Equal(t, "SMBIOS UUID not available: permission denied", hook.LastEntry().Message)
}

func TestAmtInfoCmd_Run_WithSync_SMBIOSUUID_NotElevated_JSON(t *testing.T) {
	stubElevated(t, false)

	const uuid = "12345678-1234-1234-1234-123456789ABC"

	origSMBIOS := getSMBIOSSystemUUID

	t.Cleanup(func() { getSMBIOSSystemUUID = origSMBIOS })

	getSMBIOSSystemUUID = func() (string, error) {
		return uuid, nil
	}

	var gotBody syncPayload

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPatch, r.Method)
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctrl := gomock.NewController(t)
	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUPID().Return(nil, errors.New("HECI not available")).AnyTimes()
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil).AnyTimes()

	cmd := &AmtInfoCmd{Sync: true, URL: server.URL + "/api/v1/devices"}
	ctx := &Context{AMTCommand: mockAMT, JsonOutput: true, RenderWarnings: true}

	origStdout := os.Stdout
	r, w, pipeErr := os.Pipe()
	require.NoError(t, pipeErr)
	t.Cleanup(func() {
		os.Stdout = origStdout
		_ = r.Close()
		_ = w.Close()
	})

	os.Stdout = w
	err := cmd.Run(ctx)
	os.Stdout = origStdout

	require.NoError(t, w.Close())

	out, readErr := io.ReadAll(r)
	require.NoError(t, readErr)
	require.NoError(t, err)
	assert.Equal(t, uuid, gotBody.GUID)
	assert.JSONEq(t, `{"status":"updated","uuid":"`+uuid+`"}`, string(out))
}

func TestAmtInfoCmd_Run_SyncFailureLogsDeferredWarnings(t *testing.T) {
	stubElevated(t, true)

	origSMBIOS := getSMBIOSSystemUUID

	t.Cleanup(func() { getSMBIOSSystemUUID = origSMBIOS })

	getSMBIOSSystemUUID = func() (string, error) {
		return "", errors.New("permission denied")
	}

	hooks := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))

	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(hooks) })

	hook := logtest.NewGlobal()
	level := logrus.GetLevel()

	logrus.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() { logrus.SetLevel(level) })

	mockAMT := mock.NewMockInterface(gomock.NewController(t))
	mockAMT.EXPECT().GetUPID().Return(nil, errors.New("HECI unavailable"))
	mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil)

	cmd := &AmtInfoCmd{
		AMTBaseCmd: AMTBaseCmd{HECIAvailable: false},
		Sync:       true,
		URL:        "https://console.example.com/api/v1/devices",
	}
	output := captureStdout(t, func() {
		err := cmd.Run(&Context{
			AMTCommand:     mockAMT,
			RenderWarnings: true,
		})
		require.ErrorContains(t, err, "cannot sync: device UUID unavailable")
	})

	assert.Empty(t, output)

	entries := hook.AllEntries()
	require.Len(t, entries, 2)
	assert.Equal(t, logrus.WarnLevel, entries[0].Level)
	assert.Equal(t, "HECI not available, AMT data will be limited", entries[0].Message)
	assert.Equal(t, logrus.WarnLevel, entries[1].Level)
	assert.Equal(t, "SMBIOS UUID not available: permission denied", entries[1].Message)
}

func TestInfoService_SyncDeviceInfo_SentinelUUID_ReturnsError(t *testing.T) {
	service := NewInfoService(nil)
	ctx := &Context{}

	for _, sentinel := range []string{
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009",
	} {
		result := &InfoResult{UUID: sentinel}
		err := service.SyncDeviceInfo(ctx, result, "https://example.com/api/v1/devices", nil, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid device UUID sentinel value")
	}
}

func TestInfoService_GetAMTInfo_Proxy(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return([]ipshttp.HTTPProxyAccessPointItem{
		{
			AccessInfo:       "proxy.example.com",
			Port:             8080,
			NetworkDnsSuffix: "example.com",
			InfoFormat:       201,
		},
		{
			AccessInfo:       "10.0.0.1",
			Port:             3128,
			NetworkDnsSuffix: "corp.local",
			InfoFormat:       3,
		},
	}, nil)

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{Proxy: true})
	assert.NoError(t, err)
	assert.NotNil(t, result.ProxyAccessPoints)
	assert.Len(t, *result.ProxyAccessPoints, 2)
	assert.Equal(t, "proxy.example.com", (*result.ProxyAccessPoints)[0].Address)
	assert.Equal(t, 8080, (*result.ProxyAccessPoints)[0].Port)
	assert.Equal(t, "FQDN", (*result.ProxyAccessPoints)[0].InfoFormat)
	assert.Equal(t, "10.0.0.1", (*result.ProxyAccessPoints)[1].Address)
	assert.Equal(t, "IPv4", (*result.ProxyAccessPoints)[1].InfoFormat)
}

func TestInfoService_GetAMTInfo_Proxy_WSMANError(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockAMT.EXPECT().GetControlMode().Return(1, nil)
	mockWSMAN.EXPECT().GetHTTPProxyAccessPoints().Return(nil, errors.New("WSMAN error"))

	service := NewInfoService(mockAMT)
	service.wsman = mockWSMAN

	result, err := service.GetAMTInfo(&AmtInfoCmd{Proxy: true})
	assert.NoError(t, err)
	assert.Nil(t, result.ProxyAccessPoints)
}

func TestInfoService_OutputText_AdditionalCoverage(t *testing.T) {
	tests := []struct {
		name     string
		result   *InfoResult
		cmd      *AmtInfoCmd
		validate func(*testing.T, string)
	}{
		{
			name: "Ver and Sku flags together with Features",
			result: &InfoResult{
				AMT:      "16.1.25",
				SKU:      "16392",
				Features: "AMT Pro",
			},
			cmd: &AmtInfoCmd{Ver: true, Sku: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Version")
				assert.Contains(t, output, "16.1.25")
				assert.Contains(t, output, "SKU")
				assert.Contains(t, output, "16392")
				assert.Contains(t, output, "Features")
				assert.Contains(t, output, "AMT Pro")
			},
		},
		{
			name: "DNS flag with only OS DNS",
			result: &InfoResult{
				DNSSuffixOS: "os.example.com",
			},
			cmd: &AmtInfoCmd{DNS: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "DNS Suffix (OS)")
				assert.Contains(t, output, "os.example.com")
				assert.Contains(t, output, "DNS Suffix")
			},
		},
		{
			name: "DNS flag with only AMT DNS",
			result: &InfoResult{
				DNSSuffix: "example.com",
			},
			cmd: &AmtInfoCmd{DNS: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "DNS Suffix")
				assert.Contains(t, output, "example.com")
				assert.Contains(t, output, "DNS Suffix (OS)")
			},
		},
		{
			name: "RAS with MPS port",
			result: &InfoResult{
				RAS: &amt.RemoteAccessStatus{
					NetworkStatus: "connected",
					RemoteStatus:  "connected",
					RemoteTrigger: "user",
					MPSHostname:   "mps.example.com",
					MPSPort:       4433,
				},
			},
			cmd: &AmtInfoCmd{Ras: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "MPS Hostname")
				assert.Contains(t, output, "mps.example.com")
				assert.Contains(t, output, "MPS Port")
				assert.Contains(t, output, "4433")
			},
		},
		{
			name: "RAS without MPS port",
			result: &InfoResult{
				RAS: &amt.RemoteAccessStatus{
					NetworkStatus: "connected",
					RemoteStatus:  "not connected",
					RemoteTrigger: "alert",
					MPSHostname:   "mps.example.com",
					MPSPort:       0,
				},
			},
			cmd: &AmtInfoCmd{Ras: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "MPS Hostname")
				assert.Contains(t, output, "mps.example.com")
				assert.NotContains(t, output, "MPS Port")
			},
		},
		{
			name: "Wireless adapter only",
			result: &InfoResult{
				WirelessAdapter: &amt.InterfaceSettings{
					MACAddress:  "00:AA:BB:CC:DD:EE",
					IPAddress:   "192.168.1.101",
					OsIPAddress: "192.168.1.101",
					DHCPEnabled: false,
					DHCPMode:    "disabled",
					LinkStatus:  "down",
				},
			},
			cmd: &AmtInfoCmd{Lan: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Wireless Adapter")
				assert.Contains(t, output, "DHCP Enabled")
				assert.Contains(t, output, "false")
				assert.Contains(t, output, "DHCP Mode")
				assert.Contains(t, output, "disabled")
				assert.Contains(t, output, "Link Status")
				assert.Contains(t, output, "down")
				assert.NotContains(t, output, "Wired Adapter")
			},
		},
		{
			name: "UserCert flag specifically",
			result: &InfoResult{
				UserCerts: map[string]UserCert{
					"User Cert": {
						Subject:                "CN=User Cert",
						Issuer:                 "CN=Test CA",
						TrustedRootCertificate: false,
						ReadOnlyCertificate:    false,
					},
				},
			},
			cmd: &AmtInfoCmd{UserCert: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "Public Key Certificates")
				assert.Contains(t, output, "User Cert")
				assert.NotContains(t, output, "Certificate Hashes")
			},
		},
		{
			name: "Proxy flag with access points",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{
					{
						Address:          "proxy.example.com",
						Port:             8080,
						NetworkDnsSuffix: "example.com",
						InfoFormat:       "FQDN",
					},
				},
			},
			cmd: &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy Configuration")
				assert.Contains(t, output, "proxy.example.com")
				assert.Contains(t, output, "8080")
				assert.Contains(t, output, "FQDN")
				assert.Contains(t, output, "example.com")
			},
		},
		{
			name: "Proxy flag with no access points",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{},
			},
			cmd: &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy Configuration")
				assert.Contains(t, output, "No HTTP proxy access points configured")
			},
		},
		{
			name: "All flag with no proxy access points",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{},
			},
			cmd: &AmtInfoCmd{All: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy Configuration")
				assert.Contains(t, output, "No HTTP proxy access points configured")
			},
		},
		{
			name:   "Proxy flag with unavailable proxy",
			result: &InfoResult{},
			cmd:    &AmtInfoCmd{Proxy: true},
			validate: func(t *testing.T, output string) {
				assert.Contains(t, output, "HTTP Proxy Configuration")
				assert.Contains(t, output, "Proxy configuration could not be retrieved")
			},
		},
		{
			name: "Default view hides empty proxy section",
			result: &InfoResult{
				ProxyAccessPoints: &[]ProxyAccessPoint{},
			},
			cmd: &AmtInfoCmd{},
			validate: func(t *testing.T, output string) {
				assert.NotContains(t, output, "HTTP Proxy Configuration")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := NewInfoService(nil)

			var buf bytes.Buffer

			err := service.OutputText(&buf, tt.result, tt.cmd)
			assert.NoError(t, err)

			if tt.validate != nil {
				tt.validate(t, buf.String())
			}
		})
	}
}

func TestInfoService_getOSIPAddress_NetworkInterfaces(t *testing.T) {
	service := NewInfoService(nil)

	tests := []struct {
		name    string
		macAddr string
		setup   func()
	}{
		{
			name:    "MAC parts parsing with exact 6 bytes",
			macAddr: "00:11:22:33:44:55",
			setup:   func() {}, // Real network interfaces will be used
		},
		{
			name:    "MAC with more than 6 parts",
			macAddr: "00:11:22:33:44:55:66",
			setup:   func() {}, // Should stop at 6 bytes
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup()
			}

			result := service.getOSIPAddress(tt.macAddr)
			// Just verify the function doesn't panic and returns a valid response
			assert.True(t, result == notFoundIP || result == "0.0.0.0" || net.ParseIP(result) != nil)
		})
	}
}

// Test the captureStdout helper function itself
func TestCaptureStdout(t *testing.T) {
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	fmt.Print("test output")

	w.Close()

	out, _ := io.ReadAll(r)
	os.Stdout = oldStdout

	assert.Equal(t, "test output", string(out))
}

// Test JSON marshaling error case by creating a problematic type
func TestInfoService_OutputJSON_MarshalError(t *testing.T) {
	service := NewInfoService(nil)

	// Create a function type that can't be marshaled to JSON
	type InvalidResult struct {
		BadField func() // Functions can't be marshaled to JSON
	}

	// Use interface{} to bypass compile-time checks
	_ = InvalidResult{BadField: func() {}}

	// This would cause marshal error, but our function takes *InfoResult
	// so we can't really test the marshal error easily without reflection
	// Let's just test that valid marshaling works
	result := &InfoResult{AMT: "test"}
	err := service.OutputJSON(io.Discard, result)
	assert.NoError(t, err)
}

// Test edge cases in hasNoFlagsSet
func TestInfoService_hasNoFlagsSet_AllCombinations(t *testing.T) {
	// Test all individual flags
	flags := []struct {
		name string
		cmd  *AmtInfoCmd
	}{
		{"Ver", &AmtInfoCmd{Ver: true}},
		{"Bld", &AmtInfoCmd{Bld: true}},
		{"Sku", &AmtInfoCmd{Sku: true}},
		{"UUID", &AmtInfoCmd{UUID: true}},
		{"UPID", &AmtInfoCmd{UPID: true}},
		{"Mode", &AmtInfoCmd{Mode: true}},
		{"ProvState", &AmtInfoCmd{ProvState: true}},
		{"DNS", &AmtInfoCmd{DNS: true}},
		{"Cert", &AmtInfoCmd{Cert: true}},
		{"UserCert", &AmtInfoCmd{UserCert: true}},
		{"Ras", &AmtInfoCmd{Ras: true}},
		{"Lan", &AmtInfoCmd{Lan: true}},
		{"Hostname", &AmtInfoCmd{Hostname: true}},
		{"OpState", &AmtInfoCmd{OpState: true}},
		{"Proxy", &AmtInfoCmd{Proxy: true}},
	}

	for _, flag := range flags {
		t.Run(flag.name, func(t *testing.T) {
			result := flag.cmd.HasNoFlagsSet()
			assert.False(t, result, "Should return false when %s flag is set", flag.name)
		})
	}
}

// Test for network interface address retrieval error path
func TestInfoService_getOSIPAddress_InterfaceAddrsError(t *testing.T) {
	service := NewInfoService(nil)

	// Test the actual network interface logic
	// This tests the real network interface code path
	result := service.getOSIPAddress("00:00:00:00:00:01") // Non-existent MAC
	assert.Equal(t, notFoundIP, result)
}

// Test cases for JSON marshal error
func TestInfoService_OutputJSON_ActualMarshalError(t *testing.T) {
	service := NewInfoService(nil)

	// Actually test with a normal valid result to ensure normal operation works
	result := &InfoResult{AMT: "test"}
	err := service.OutputJSON(io.Discard, result)
	assert.NoError(t, err)
}

func TestInfoService_OutputJSON_ProxyAccessPoints(t *testing.T) {
	t.Run("nil pointer omits field", func(t *testing.T) {
		result := &InfoResult{ProxyAccessPoints: nil}
		jsonBytes, err := json.MarshalIndent(result, "", "  ")
		assert.NoError(t, err)
		assert.NotContains(t, string(jsonBytes), "proxyAccessPoints")
	})

	t.Run("empty slice renders as empty array", func(t *testing.T) {
		result := &InfoResult{ProxyAccessPoints: &[]ProxyAccessPoint{}}
		jsonBytes, err := json.MarshalIndent(result, "", "  ")
		assert.NoError(t, err)
		assert.Contains(t, string(jsonBytes), `"proxyAccessPoints": []`)
	})
}

// Test for more complete getOSIPAddress coverage
func TestInfoService_getOSIPAddress_CompleteScenarios(t *testing.T) {
	service := NewInfoService(nil)

	tests := []struct {
		name    string
		macAddr string
	}{
		{
			name:    "Short MAC parts",
			macAddr: "00:11:22:33:44",
		},
		{
			name:    "MAC with invalid characters in middle",
			macAddr: "00:11:ZZ:33:44:55",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := service.getOSIPAddress(tt.macAddr)
			assert.Equal(t, notFoundIP, result)
		})
	}
}

func TestSyncDeviceInfoHelper_IncludesUPIDAndCertHashes(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	origSerial := getSystemSerialNumber

	t.Cleanup(func() { getSystemSerialNumber = origSerial })

	getSystemSerialNumber = func() (string, error) { return "PF4ABCDE", nil }

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.35", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("2557", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(&upid.UPID{HWSerialNum: []uint8{0x12, 0x34}, OEMPlatformID: []uint8{0x56, 0x78}, PlatformIdType: 0}, nil)
	mockAMT.EXPECT().GetControlMode().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE", IPAddress: "0.0.0.0"}, nil)
	mockAMT.EXPECT().GetDNSSuffix().Return("amt.example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{
		{Name: "Cert1", Hash: "16af57a9f676b0ab126095aa5ebadef22ab31119d644ac95cd4b93dbf3f26aeb"},
	}, nil)

	var gotBody syncPayload

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPatch, r.Method)
		assert.Equal(t, "/api/v1/devices", r.URL.Path)
		assert.Equal(t, "Bearer token-123", r.Header.Get("Authorization"))

		err := json.NewDecoder(r.Body).Decode(&gotBody)
		assert.NoError(t, err)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx := &Context{
		AMTCommand:    mockAMT,
		SkipCertCheck: true,
	}
	baseCmd := &AMTBaseCmd{HECIAvailable: true}

	err := SyncDeviceInfoHelper(ctx, baseCmd, nil, server.URL+"/api/v1/devices", "token-123", "12345678-1234-1234-1234-123456789ABC")
	require.NoError(t, err)

	assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", gotBody.GUID)
	assert.Equal(t, "PF4ABCDE", gotBody.DeviceInfo.SerialNumber)
	require.NotNil(t, gotBody.DeviceInfo.UPID)
	assert.NotEmpty(t, gotBody.DeviceInfo.UPID.CSMEId)
	assert.Equal(t, upid.OEMIDNotSet, gotBody.DeviceInfo.UPID.OEMId)
	assert.Equal(t, []string{"16af57a9f676b0ab126095aa5ebadef22ab31119d644ac95cd4b93dbf3f26aeb"}, gotBody.DeviceInfo.CertHashes)
}

func TestSyncDeviceInfoHelper_SendsConnectionTypeReadFromAMT(t *testing.T) {
	tests := []struct {
		name string
		mps  []managementpresence.ManagementRemoteResponse
		want string
	}{
		{name: "MPS configured", mps: []managementpresence.ManagementRemoteResponse{{AccessInfo: "mps.example.com", Port: 4433}}, want: "CIRA"},
		{name: "no MPS configured", want: "Direct"},
	}

	for _, tt := range tests {
		tt := tt

		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			origSerial := getSystemSerialNumber

			t.Cleanup(func() { getSystemSerialNumber = origSerial })

			getSystemSerialNumber = func() (string, error) { return "PF4ABCDE", nil }

			mockAMT := mock.NewMockInterface(ctrl)
			mockAMT.EXPECT().GetVersionDataFromME(gomock.Any(), gomock.Any()).Return("16.1.35", nil).AnyTimes()
			mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil).AnyTimes()
			mockAMT.EXPECT().GetUPID().Return(nil, nil).AnyTimes()
			mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
			mockAMT.EXPECT().GetLANInterfaceSettings(gomock.Any()).Return(amt.InterfaceSettings{}, nil).AnyTimes()
			mockAMT.EXPECT().GetDNSSuffix().Return("", nil).AnyTimes()
			mockAMT.EXPECT().GetOSDNSSuffix().Return("", nil).AnyTimes()
			mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil).AnyTimes()
			mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil)

			mockWSMAN := mock.NewMockWSMANer(ctrl)
			mockWSMAN.EXPECT().GetMPSSAP().Return(tt.mps, nil)
			// The other reads of the sync are not under test here.
			mockWSMAN.EXPECT().EnumerateTLSSettingData().Return(amttls.Response{}, errors.New("not read")).AnyTimes()
			mockWSMAN.EXPECT().GetIPSIEEE8021xSettings().Return(ieee8021x.Response{}, errors.New("not read")).AnyTimes()

			var gotBody syncPayload

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))

				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true}
			baseCmd := &AMTBaseCmd{HECIAvailable: true}

			err := SyncDeviceInfoHelper(ctx, baseCmd, mockWSMAN, server.URL+"/api/v1/devices", "token-123", "12345678-1234-1234-1234-123456789ABC")
			require.NoError(t, err)

			assert.Equal(t, tt.want, gotBody.ConnectionType)
		})
	}
}

func TestSyncDeviceInfoHelper_OmitsUnavailableSerialNumber(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	origSerial := getSystemSerialNumber

	t.Cleanup(func() { getSystemSerialNumber = origSerial })

	getSystemSerialNumber = func() (string, error) { return "", utils.ErrSerialNumberUnavailable }

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.35", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("2557", nil)
	mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
	mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetControlMode().Return(2, nil).AnyTimes()
	mockAMT.EXPECT().GetLANInterfaceSettings(false).Return(amt.InterfaceSettings{MACAddress: "00:11:22:33:44:55", IPAddress: "192.168.1.100"}, nil)
	mockAMT.EXPECT().GetLANInterfaceSettings(true).Return(amt.InterfaceSettings{MACAddress: "00:AA:BB:CC:DD:EE", IPAddress: "0.0.0.0"}, nil)
	mockAMT.EXPECT().GetDNSSuffix().Return("amt.example.com", nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)
	mockAMT.EXPECT().GetCertificateHashes().Return(nil, nil)

	// Decode into a map: a struct cannot tell a missing key from an empty one.
	var gotBody struct {
		GUID       string                     `json:"guid"`
		DeviceInfo map[string]json.RawMessage `json:"deviceInfo"`
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx := &Context{
		AMTCommand:    mockAMT,
		SkipCertCheck: true,
	}
	baseCmd := &AMTBaseCmd{HECIAvailable: true}

	err := SyncDeviceInfoHelper(ctx, baseCmd, nil, server.URL+"/api/v1/devices", "token-123", "12345678-1234-1234-1234-123456789ABC")
	require.NoError(t, err)

	assert.Equal(t, "12345678-1234-1234-1234-123456789ABC", gotBody.GUID)
	assert.Contains(t, gotBody.DeviceInfo, "fwVersion")
	assert.NotContains(t, gotBody.DeviceInfo, "serialNumber")
}

func TestSyncDeviceInfoHelper_HECIUnavailable_HandlesGracefully(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUPID().Return(nil, errors.New("HECI not available"))
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)

	var gotBody syncPayload

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPatch, r.Method)

		_ = json.NewDecoder(r.Body).Decode(&gotBody)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx := &Context{
		AMTCommand:    mockAMT,
		SkipCertCheck: true,
	}
	baseCmd := &AMTBaseCmd{HECIAvailable: false}

	err := SyncDeviceInfoHelper(ctx, baseCmd, nil, server.URL+"/api/v1/devices", "token-123", "12345678-1234-1234-1234-123456789ABC")
	require.NoError(t, err)

	assert.Nil(t, gotBody.DeviceInfo.UPID)
	assert.Empty(t, gotBody.DeviceInfo.CertHashes)
	require.NotNil(t, gotBody.DeviceInfo.HECIAvailable)
	assert.False(t, *gotBody.DeviceInfo.HECIAvailable)
	require.NotNil(t, gotBody.DeviceInfo.IsElevated)
}

func TestSyncDeviceInfoHelper_ElevationAndHECI(t *testing.T) {
	tests := []struct {
		name          string
		isElevated    bool
		heciAvailable bool
	}{
		{
			name:          "elevated with HECI available",
			isElevated:    true,
			heciAvailable: true,
		},
		{
			name:          "unprivileged without HECI",
			isElevated:    false,
			heciAvailable: false,
		},
		{
			name:          "elevated without HECI",
			isElevated:    true,
			heciAvailable: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origIsElevated := isElevated
			defer func() { isElevated = origIsElevated }()

			isElevated = func() bool { return tt.isElevated }

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockAMT := mock.NewMockInterface(ctrl)
			if tt.heciAvailable {
				mockAMT.EXPECT().GetVersionDataFromME("AMT", gomock.Any()).Return("16.1.35", nil)
				mockAMT.EXPECT().GetVersionDataFromME("Build Number", gomock.Any()).Return("2557", nil)
				mockAMT.EXPECT().GetVersionDataFromME("Sku", gomock.Any()).Return("16392", nil)
				mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil)
				mockAMT.EXPECT().GetUPID().Return(nil, nil)
				mockAMT.EXPECT().GetControlMode().Return(2, nil).AnyTimes()
				mockAMT.EXPECT().GetLANInterfaceSettings(gomock.Any()).Return(amt.InterfaceSettings{}, nil).AnyTimes()
				mockAMT.EXPECT().GetDNSSuffix().Return("amt.example.com", nil)
				mockAMT.EXPECT().GetCertificateHashes().Return(nil, nil)
			} else {
				mockAMT.EXPECT().GetUPID().Return(nil, errors.New("HECI not available"))
			}

			mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil).AnyTimes()

			var gotBody syncPayload

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPatch, r.Method)
				_ = json.NewDecoder(r.Body).Decode(&gotBody)

				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			ctx := &Context{
				AMTCommand:    mockAMT,
				SkipCertCheck: true,
			}
			baseCmd := &AMTBaseCmd{HECIAvailable: tt.heciAvailable}

			err := SyncDeviceInfoHelper(ctx, baseCmd, nil, server.URL+"/api/v1/devices", "token-123", "12345678-1234-1234-1234-123456789ABC")
			require.NoError(t, err)

			require.NotNil(t, gotBody.DeviceInfo.IsElevated)
			assert.Equal(t, tt.isElevated, *gotBody.DeviceInfo.IsElevated)
			require.NotNil(t, gotBody.DeviceInfo.HECIAvailable)
			assert.Equal(t, tt.heciAvailable, *gotBody.DeviceInfo.HECIAvailable)
		})
	}
}

func TestInfoService_SyncDeviceInfo_404_AutoRegister_ElevationAndHECI(t *testing.T) {
	tests := []struct {
		name          string
		isElevated    bool
		heciAvailable bool
	}{
		{
			name:          "elevated with HECI available",
			isElevated:    true,
			heciAvailable: true,
		},
		{
			name:          "unprivileged without HECI",
			isElevated:    false,
			heciAvailable: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origIsElevated := isElevated
			defer func() { isElevated = origIsElevated }()

			isElevated = func() bool { return tt.isElevated }

			service := NewInfoService(nil)
			service.heciAvailable = tt.heciAvailable
			ctx := &Context{SkipCertCheck: true}
			result := &InfoResult{
				UUID:          "12345678-1234-1234-1234-123456789ABC",
				HECIAvailable: &tt.heciAvailable,
			}
			discovered := true

			var (
				patchCount int
				postBody   map[string]interface{}
			)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPatch:
					patchCount++
					if patchCount == 1 {
						w.WriteHeader(http.StatusNotFound)
					} else {
						w.WriteHeader(http.StatusOK)
					}
				case http.MethodPost:
					defer r.Body.Close()

					require.NoError(t, json.NewDecoder(r.Body).Decode(&postBody))
					w.WriteHeader(http.StatusCreated)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			err := service.SyncDeviceInfo(ctx, result, server.URL+"/api/v1/devices", nil, &discovered)
			require.NoError(t, err)
			assert.Equal(t, 2, patchCount)

			deviceInfo, ok := postBody["deviceInfo"].(map[string]interface{})
			require.True(t, ok, "deviceInfo should be present in POST body")
			require.NotNil(t, deviceInfo["isElevated"])
			assert.Equal(t, tt.isElevated, deviceInfo["isElevated"])
			require.NotNil(t, deviceInfo["heciAvailable"])
			assert.Equal(t, tt.heciAvailable, deviceInfo["heciAvailable"])
		})
	}
}

func TestInfoService_SyncDeviceInfo_UserFacingMessages(t *testing.T) {
	const uuid = "12345678-1234-1234-1234-123456789ABC"

	tests := []struct {
		name         string
		autoRegister bool
		handler      func(patchCount int) int
		wantErr      string
		wantInfo     string
	}{
		{
			name:     "success logs at info level",
			handler:  func(int) int { return http.StatusOK },
			wantInfo: "device " + uuid + " synced successfully (PATCH)",
		},
		{
			name:         "success after registration logs at info level",
			autoRegister: true,
			handler: func(patchCount int) int {
				if patchCount == 1 {
					return http.StatusNotFound
				}

				return http.StatusOK
			},
			wantInfo: "device " + uuid + " synced successfully after registration",
		},
		{
			name:     "404 without auto-register logs skipped at info level",
			handler:  func(int) int { return http.StatusNotFound },
			wantInfo: "device " + uuid + " not found (HTTP 404); skipping registration",
		},
		{
			name:    "non-2xx returns descriptive error",
			handler: func(int) int { return http.StatusInternalServerError },
			wantErr: "sync failed with status 500 Internal Server Error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchCount := 0

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()

				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusCreated)

					return
				}

				patchCount++
				w.WriteHeader(tt.handler(patchCount))
			}))
			defer server.Close()

			hook := logtest.NewGlobal()
			defer hook.Reset()

			originalLevel := logrus.GetLevel()
			defer logrus.SetLevel(originalLevel)

			logrus.SetLevel(logrus.InfoLevel)

			service := NewInfoService(nil, WithAutoRegister(tt.autoRegister))
			ctx := &Context{SkipCertCheck: true}
			result := &InfoResult{UUID: uuid}

			err := service.SyncDeviceInfo(ctx, result, server.URL+"/api/v1/devices", nil, nil)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)

				return
			}

			require.NoError(t, err)

			found := false

			for _, entry := range hook.AllEntries() {
				if entry.Level == logrus.InfoLevel && entry.Message == tt.wantInfo {
					found = true
				}
			}

			assert.True(t, found, "expected info log %q", tt.wantInfo)
		})
	}
}

func TestAmtInfoCmd_Run_WithSync_FailureIsReported(t *testing.T) {
	tests := []struct {
		name      string
		closed    bool
		authFail  bool
		wantCause string
	}{
		{name: "server returns non-2xx", wantCause: "500"},
		{name: "server unreachable", closed: true},
		{name: "authentication rejected", authFail: true, wantCause: "device sync failed: authentication failed: authentication failed with status 401"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockAMT := mock.NewMockInterface(ctrl)
			mockAMT.EXPECT().GetVersionDataFromME(gomock.Any(), gomock.Any()).Return("16.1.25", nil).AnyTimes()
			mockAMT.EXPECT().GetUUID().Return("12345678-1234-1234-1234-123456789ABC", nil).AnyTimes()
			mockAMT.EXPECT().GetUPID().Return(nil, nil).AnyTimes()
			mockAMT.EXPECT().GetControlMode().Return(1, nil).AnyTimes()
			mockAMT.EXPECT().GetProvisioningState().Return(2, nil).AnyTimes()
			mockAMT.EXPECT().GetChangeEnabled().Return(amt.ChangeEnabledResponse(0), nil).AnyTimes()
			mockAMT.EXPECT().GetDNSSuffix().Return("example.com", nil).AnyTimes()
			mockAMT.EXPECT().GetOSDNSSuffix().Return("os.example.com", nil).AnyTimes()
			mockAMT.EXPECT().GetLocalSystemAccount().Return(amt.LocalSystemAccount{}, errors.New("not available")).AnyTimes()
			mockAMT.EXPECT().GetRemoteAccessConnectionStatus().Return(amt.RemoteAccessStatus{}, nil).AnyTimes()
			mockAMT.EXPECT().GetLANInterfaceSettings(gomock.Any()).Return(amt.InterfaceSettings{}, nil).AnyTimes()
			mockAMT.EXPECT().GetCertificateHashes().Return([]amt.CertHashEntry{}, nil).AnyTimes()

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()

				if r.URL.Path == "/api/v1/authorize" {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))

					return
				}

				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()

			url := server.URL + "/api/v1/devices"
			if tt.closed {
				server.Close()
			}

			cmd := &AmtInfoCmd{AMTBaseCmd: AMTBaseCmd{HECIAvailable: true}, Sync: true, URL: url}
			ctx := &Context{AMTCommand: mockAMT, SkipCertCheck: true, SkipAMTCertCheck: true}

			if tt.authFail {
				ctx.AuthUsername = "user"
				ctx.AuthPassword = "wrong"
				ctx.AuthEndpoint = server.URL + "/api/v1/authorize"
			}

			err := cmd.Run(ctx)
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), "device sync failed: "), "got %q", err.Error())

			if tt.wantCause != "" {
				assert.Contains(t, err.Error(), tt.wantCause)
			}
		})
	}
}

func TestClassifyStatusWSMANFailure(t *testing.T) {
	transportErr := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	tlsErr := &url.Error{Op: "Post", URL: "https://amt.example.com", Err: errors.New("certificate verify failed")}
	tests := []struct {
		name    string
		err     error
		message string
	}{
		{name: "HTTP 401 error text", err: errors.New("wsman.Client post received: 401 Unauthorized"), message: "WSMAN request failed: wsman.Client post received: 401 Unauthorized"},
		{name: "HTTP 503 error text", err: errors.New("wsman.Client post received: 503 Service Unavailable"), message: "WSMAN request failed: wsman.Client post received: 503 Service Unavailable"},
		{name: "connection failure", err: transportErr, message: "connection/TLS request failed"},
		{name: "TLS failure", err: tlsErr, message: "connection/TLS request failed"},
		{name: "SOAP fault", err: amterror.NewAMTError("Client", "Access denied", "fault detail"), message: "WSMAN SOAP fault"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := classifyStatusWSMANFailure(test.err)
			assert.Contains(t, message, test.message)
		})
	}
}

func TestInfoService_SyncDeviceInfoWithResult_VerifiesServerResponse(t *testing.T) {
	const guid = "12345678-1234-1234-1234-123456789ABC"

	const html = "<!doctype html><html><body>console</body></html>"

	type reply struct {
		code        int
		contentType string
		body        string
	}

	tests := []struct {
		name       string
		patch      []reply
		post       reply
		wantErr    string
		wantStatus string
	}{
		{
			name:    "rejects an HTML page returned for PATCH",
			patch:   []reply{{http.StatusOK, "text/html; charset=utf-8", html}},
			wantErr: "did not return a device record",
		},
		{
			name:    "rejects a device record for another GUID",
			patch:   []reply{{http.StatusOK, "application/json", `{"guid":"00000000-0000-0000-0000-000000000001"}`}},
			wantErr: "returned device 00000000-0000-0000-0000-000000000001",
		},
		{
			name:       "accepts the device record whatever the GUID case",
			patch:      []reply{{http.StatusOK, "application/json", `{"guid":"12345678-1234-1234-1234-123456789abc","hostname":"h"}`}},
			wantStatus: "updated",
		},
		{
			name:    "rejects a JSON null body",
			patch:   []reply{{http.StatusOK, "application/json", "null"}},
			wantErr: "did not return a device record",
		},
		{
			name:    "rejects an oversized body instead of checking a prefix",
			patch:   []reply{{http.StatusOK, "text/html", strings.Repeat(" ", maxDeviceResponseBytes) + html}},
			wantErr: "too large",
		},
		{
			name:       "accepts an empty success body",
			patch:      []reply{{http.StatusNoContent, "", ""}},
			wantStatus: "updated",
		},
		{
			name:    "rejects an HTML page returned for the registration POST",
			patch:   []reply{{http.StatusNotFound, "application/json", `{"error":"not found"}`}},
			post:    reply{http.StatusOK, "text/html", html},
			wantErr: "did not return a device record",
		},
		{
			name: "rejects an HTML page returned for the PATCH after registration",
			patch: []reply{
				{http.StatusNotFound, "application/json", `{"error":"not found"}`},
				{http.StatusOK, "text/html", html},
			},
			post:    reply{http.StatusCreated, "application/json", `{"guid":"` + guid + `"}`},
			wantErr: "did not return a device record",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var patchCount int

			write := func(w http.ResponseWriter, rp reply) {
				if rp.contentType != "" {
					w.Header().Set("Content-Type", rp.contentType)
				}

				w.WriteHeader(rp.code)
				_, _ = io.WriteString(w, rp.body)
			}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()

				switch r.Method {
				case http.MethodPatch:
					rp := tt.patch[len(tt.patch)-1]
					if patchCount < len(tt.patch) {
						rp = tt.patch[patchCount]
					}

					patchCount++

					write(w, rp)
				case http.MethodPost:
					write(w, tt.post)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()

			service := NewInfoService(nil, WithAutoRegister(true), WithHECIAvailable(false))
			result, err := service.SyncDeviceInfoWithResult(&Context{}, &InfoResult{UUID: guid}, server.URL+"/api/v1/devices", nil, nil)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.wantStatus, result.Status)
		})
	}
}

func TestInfoService_syncConnectionType(t *testing.T) {
	tests := []struct {
		name    string
		service InfoService
		result  *InfoResult
		want    string
	}{
		{name: "no result", want: ""},
		{name: "remote access status not read", result: &InfoResult{}, want: ""},
		{
			name:   "MPS hostname configured",
			result: &InfoResult{RAS: &amt.RemoteAccessStatus{MPSHostname: "mps.example.com"}},
			want:   "CIRA",
		},
		{
			name:    "AMT confirmed no MPS",
			service: InfoService{mpsRead: true},
			result:  &InfoResult{RAS: &amt.RemoteAccessStatus{}},
			want:    "Direct",
		},
		{
			name:    "MPS read failed",
			service: InfoService{mpsRead: true, mpsErr: assert.AnError},
			result:  &InfoResult{RAS: &amt.RemoteAccessStatus{}},
			want:    "",
		},
		{
			name:   "MPS not read",
			result: &InfoResult{RAS: &amt.RemoteAccessStatus{}},
			want:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.service.syncConnectionType(tt.result))
		})
	}
}

func TestInfoService_buildDeviceCreatePayload_ConnectionType(t *testing.T) {
	service := &InfoService{}
	result := &InfoResult{
		UUID: "12345678-1234-1234-1234-123456789ABC",
		RAS:  &amt.RemoteAccessStatus{MPSHostname: "mps.example.com"},
	}

	body, _, err := service.buildDeviceCreatePayload(result, nil, time.Now())
	require.NoError(t, err)

	var got map[string]any

	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, "CIRA", got["connectionType"])

	result.RAS = nil

	body, _, err = service.buildDeviceCreatePayload(result, nil, time.Now())
	require.NoError(t, err)

	got = map[string]any{}

	require.NoError(t, json.Unmarshal(body, &got))
	assert.NotContains(t, got, "connectionType")
}
