/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/setupandconfiguration"
	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

// MockPasswordReader for testing password scenarios
type MockPasswordReaderSuccess struct{}

func (mpr *MockPasswordReaderSuccess) ReadPassword() (string, error) {
	return utils.TestPassword, nil
}

func (mpr *MockPasswordReaderSuccess) ReadPasswordWithConfirmation(prompt, confirmPrompt string) (string, error) {
	return utils.TestPassword, nil
}

type MockPasswordReaderFail struct{}

func (mpr *MockPasswordReaderFail) ReadPassword() (string, error) {
	return "", errors.New("Read password failed")
}

func (mpr *MockPasswordReaderFail) ReadPasswordWithConfirmation(prompt, confirmPrompt string) (string, error) {
	return "", errors.New("Read password failed")
}

type MockPasswordReaderEmpty struct{}

func (mpr *MockPasswordReaderEmpty) ReadPassword() (string, error) {
	return "", nil
}

func (mpr *MockPasswordReaderEmpty) ReadPasswordWithConfirmation(prompt, confirmPrompt string) (string, error) {
	return "", nil
}

func TestDeactivateCmd_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cmd     DeactivateCmd
		wantErr string
	}{
		{
			name: "both local and ws URL provided",
			cmd: DeactivateCmd{
				Local: true,
				URL:   "wss://example.com",
			},
			wantErr: "provide either a 'url' or a 'local', but not both",
		},
		{
			name: "partial unprovision with HTTP URL",
			cmd: DeactivateCmd{
				PartialUnprovision: true,
				URL:                "https://example.com",
			},
			wantErr: "partial unprovisioning is not supported with HTTP(S) --url",
		},
		{
			name: "partial unprovision without local",
			cmd: DeactivateCmd{
				PartialUnprovision: true,
				URL:                "wss://example.com",
			},
			wantErr: "partial unprovisioning is only supported with local flag",
		},
		{
			name: "no URL provided for remote",
			cmd: DeactivateCmd{
				Local: false,
			},
			wantErr: "-u flag is required when not using local mode",
		},
		{
			name:    "valid local mode",
			cmd:     DeactivateCmd{Local: true},
			wantErr: "",
		},
		{
			name:    "valid remote mode with ws URL",
			cmd:     DeactivateCmd{URL: "wss://example.com"},
			wantErr: "",
		},
		{
			name:    "valid HTTP console URL",
			cmd:     DeactivateCmd{URL: "https://example.com"},
			wantErr: "",
		},
		{
			name:    "valid HTTP console URL with local flag",
			cmd:     DeactivateCmd{URL: "https://example.com", Local: true},
			wantErr: "",
		},
		{
			name:    "valid local with partial",
			cmd:     DeactivateCmd{Local: true, PartialUnprovision: true},
			wantErr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cmd.Validate()

			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

// Removed TestDeactivateCmd_EnsurePasswordProvided: password handling now centralized via context + EnsureAMTPassword.

func TestDeactivateCmd_SetupTLSConfig(t *testing.T) {
	cmd := &DeactivateCmd{}

	t.Run("TLS enforced", func(t *testing.T) {
		cmd.LocalTLSEnforced = true
		ctx := &Context{SkipCertCheck: true, SkipAMTCertCheck: true, ControlMode: ControlModeACM}
		tlsConfig := cmd.setupTLSConfig(ctx)
		assert.NotNil(t, tlsConfig)
	})

	t.Run("TLS not enforced", func(t *testing.T) {
		cmd.LocalTLSEnforced = false
		ctx := &Context{ControlMode: ControlModeACM}
		tlsConfig := cmd.setupTLSConfig(ctx)
		assert.NotNil(t, tlsConfig)
	})
}

func TestDeactivateCmd_Run_Local_CCM(t *testing.T) {
	t.Run("successful CCM deactivation without password", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set the control mode directly since it's now stored in AMTBaseCmd
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.NoError(t, err)
	})

	t.Run("successful CCM deactivation with password (shows warning)", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set the control mode directly since it's now stored in AMTBaseCmd
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.NoError(t, err)
	})

	t.Run("CCM deactivation fails on unprovision error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(0, errors.New("unprovision failed"))

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set the control mode directly since it's now stored in AMTBaseCmd
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.DeactivationFailed, err)
	})

	t.Run("CCM deactivation fails on non-zero status", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(1, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set the control mode directly since it's now stored in AMTBaseCmd
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.DeactivationFailed, err)
	})

	t.Run("CCM partial unprovision not supported", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true, PartialUnprovision: true}
		// Set the control mode directly since it's now stored in AMTBaseCmd
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "partial unprovisioning is only supported in ACM mode")
	})

	t.Run("CCM deactivation does not prompt for AMT password", func(t *testing.T) {
		// Failing reader: a prompt would error before reaching Unprovision.
		originalPR := utils.PR
		utils.PR = &MockPasswordReaderFail{}

		defer func() { utils.PR = originalPR }()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT} // no AMTPassword
		cmd := DeactivateCmd{Local: true}
		cmd.ControlMode = ControlModeCCM

		assert.False(t, cmd.RequiresAMTPassword())

		err := cmd.Run(ctx)
		assert.NoError(t, err)
	})
}

func TestDeactivateCmd_Run_Local_GetControlModeFailure(t *testing.T) {
	t.Run("GetControlMode fails", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set invalid control mode to simulate failure
		cmd.ControlMode = 0 // This should trigger UnableToDeactivate

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})
}

func TestDeactivateCmd_Run_Local_UnsupportedControlMode(t *testing.T) {
	t.Run("unsupported control mode", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set unsupported control mode
		cmd.ControlMode = 0 // Pre-provisioning mode

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})
}

// Test for ACM mode password handling
func TestDeactivateCmd_Run_Local_ACM_PasswordHandling(t *testing.T) {
	originalPR := utils.PR

	t.Run("ACM mode fails when password prompt fails (Run path)", func(t *testing.T) {
		utils.PR = &MockPasswordReaderFail{}

		defer func() { utils.PR = originalPR }()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		// Provide a mock WSMAN so EnsureWSMAN short-circuits and doesn't create a real client
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := DeactivateCmd{Local: true}
		cmd.ControlMode = ControlModeACM
		cmd.WSMan = mockWSMAN

		ctx := &Context{} // Intentionally omit AMTPassword to trigger prompt
		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read AMT password")
	})

	t.Run("ACM mode fails when password is empty string (Run path)", func(t *testing.T) {
		utils.PR = &MockPasswordReaderEmpty{}

		defer func() { utils.PR = originalPR }()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := DeactivateCmd{Local: true}
		cmd.ControlMode = ControlModeACM
		cmd.WSMan = mockWSMAN

		ctx := &Context{}
		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "password cannot be empty")
	})
}

// Test for Run function routing logic
func TestDeactivateCmd_Run_Routing(t *testing.T) {
	t.Run("routes to local when Local flag is true", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set CCM control mode
		cmd.ControlMode = ControlModeCCM

		err := cmd.Run(ctx)
		assert.NoError(t, err)
	})

	// Note: Remote execution testing requires RPS mocking which is complex
	// For now, we focus on testing the routing logic and the parts we can control
}

// Test remote deactivate validation (password handling happens in Validate, not in executeRemoteDeactivate)
func TestDeactivateCmd_RemoteDeactivate_Validation(t *testing.T) {
	// Remote validation now only checks URL/local logic. Password prompting happens in Run.
	t.Run("remote deactivation Validate passes without password", func(t *testing.T) {
		cmd := DeactivateCmd{URL: "https://example.com"}
		err := cmd.Validate()
		assert.NoError(t, err)
	})
}

// Test for deactivateCCM function in isolation
func TestDeactivateCmd_DeactivateCCM(t *testing.T) {
	t.Run("CCM deactivation with password shows warning but succeeds", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{}

		err := cmd.deactivateCCM(ctx)
		assert.NoError(t, err)
	})

	t.Run("CCM deactivation without password succeeds", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{}

		err := cmd.deactivateCCM(ctx)
		assert.NoError(t, err)
	})

	t.Run("CCM deactivation fails with unprovision error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().Unprovision().Return(0, errors.New("unprovision error"))

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{}

		err := cmd.deactivateCCM(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.DeactivationFailed, err)
	})

	t.Run("CCM deactivation fails with non-zero status", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().Unprovision().Return(5, nil) // Non-zero status

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{}

		err := cmd.deactivateCCM(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.DeactivationFailed, err)
	})
}

// Test for executeLocalDeactivate function logic
func TestDeactivateCmd_ExecuteLocalDeactivate(t *testing.T) {
	t.Run("handles control mode 3 (unknown mode)", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set unknown control mode
		cmd.ControlMode = 3

		err := cmd.executeLocalDeactivate(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})

	t.Run("handles negative control mode", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
		cmd := DeactivateCmd{Local: true}
		// Set negative control mode
		cmd.ControlMode = -1

		err := cmd.executeLocalDeactivate(ctx)
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})
}

// Test control mode constants
func TestControlModeConstants(t *testing.T) {
	assert.Equal(t, 1, ControlModeCCM)
	assert.Equal(t, 2, ControlModeACM)
}

// Test edge cases for password handling
// Legacy password handling tests removed due to context-based password refactor.

// Test additional Run method edge cases
func TestRunMethodEdgeCases(t *testing.T) {
	t.Run("local deactivation with CCM and partial unprovision error", func(t *testing.T) {
		// Setup
		cmd := &DeactivateCmd{
			Local:              true,
			PartialUnprovision: true,
		}
		// Set CCM control mode
		cmd.ControlMode = ControlModeCCM

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		// Execute
		err := cmd.Run(ctx)

		// Verify
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "partial unprovisioning is only supported in ACM mode")
	})

	t.Run("local deactivation with unknown control mode", func(t *testing.T) {
		// Setup
		cmd := &DeactivateCmd{Local: true}
		// Set unknown control mode
		cmd.ControlMode = 999

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		// Execute
		err := cmd.Run(ctx)

		// Verify
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})

	t.Run("local deactivation with AMT connection failure", func(t *testing.T) {
		// Setup
		cmd := &DeactivateCmd{Local: true}
		// Set zero control mode (pre-provisioning)
		cmd.ControlMode = 0

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("test-guid", nil)

		ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		// Execute
		err := cmd.Run(ctx)

		// Verify
		assert.Error(t, err)
		assert.Equal(t, utils.UnableToDeactivate, err)
	})
}

func TestDeactivateCmd_AuthenticateWithConsole(t *testing.T) {
	t.Run("uses token when provided", func(t *testing.T) {
		cmd := &DeactivateCmd{URL: "https://console.example.com"}
		ctx := &Context{}
		ctx.AuthToken = "my-token"

		token, err := cmd.authenticateWithConsole(ctx, "https://console.example.com")
		assert.NoError(t, err)
		assert.Equal(t, "my-token", token)
	})

	t.Run("fails when no credentials provided", func(t *testing.T) {
		cmd := &DeactivateCmd{URL: "https://console.example.com"}
		ctx := &Context{}

		_, err := cmd.authenticateWithConsole(ctx, "https://console.example.com")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "authentication required")
	})

	t.Run("auth-disabled result is reused", func(t *testing.T) {
		loginRequests := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loginRequests++

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":""}`))
		}))
		t.Cleanup(srv.Close)

		ctx := &Context{}
		ctx.AuthUsername = "admin"
		ctx.AuthPassword = "anything"
		ctx.AuthEndpoint = "/api/v1/authorize"
		ctx.SkipCertCheck = true

		cmd := &DeactivateCmd{}
		first, err := cmd.authenticateWithConsole(ctx, srv.URL)
		assert.NoError(t, err)
		assert.Empty(t, first)

		second, err := cmd.authenticateWithConsole(ctx, srv.URL)
		assert.NoError(t, err)
		assert.Empty(t, second)
		assert.Equal(t, 1, loginRequests)

		syncAuth := syncAuthFlags(ctx, second)
		assert.Empty(t, syncAuth.AuthUsername)
		assert.Empty(t, syncAuth.AuthPassword)
		assert.Empty(t, syncAuth.AuthEndpoint)
	})
}

func TestSyncAuthFlags(t *testing.T) {
	t.Run("auth-disabled clears username and password", func(t *testing.T) {
		ctx := &Context{}
		ctx.AuthNotRequired = true
		ctx.AuthUsername = "admin"
		ctx.AuthPassword = "anything"
		ctx.AuthEndpoint = "/api/v1/authorize"

		auth := syncAuthFlags(ctx, "")

		assert.Empty(t, auth.AuthToken)
		assert.Empty(t, auth.AuthUsername)
		assert.Empty(t, auth.AuthPassword)
		assert.Empty(t, auth.AuthEndpoint)
	})

	t.Run("explicit token is preserved", func(t *testing.T) {
		ctx := &Context{}
		ctx.AuthNotRequired = true
		ctx.AuthUsername = "admin"
		ctx.AuthPassword = "anything"

		auth := syncAuthFlags(ctx, "explicit-token")

		assert.Equal(t, "explicit-token", auth.AuthToken)
		assert.Empty(t, auth.AuthUsername)
		assert.Empty(t, auth.AuthPassword)
	})
}

func TestDeactivateCmd_ResolveGUID(t *testing.T) {
	t.Run("uses UUID flag when provided", func(t *testing.T) {
		cmd := &DeactivateCmd{UUID: "test-guid-123"}
		ctx := &Context{}

		guid, err := cmd.resolveGUID(ctx)
		assert.NoError(t, err)
		assert.Equal(t, "test-guid-123", guid)
	})

	t.Run("uses AMTCommand when no UUID flag", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetUUID().Return("amt-guid-456", nil)

		cmd := &DeactivateCmd{}
		ctx := &Context{AMTCommand: mockAMT}

		guid, err := cmd.resolveGUID(ctx)
		assert.NoError(t, err)
		assert.Equal(t, "amt-guid-456", guid)
	})

	t.Run("fails when no UUID and no AMTCommand", func(t *testing.T) {
		cmd := &DeactivateCmd{}
		ctx := &Context{}

		_, err := cmd.resolveGUID(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unable to determine device GUID")
	})
}

// Test deleteDeviceFromConsole no-op scenarios
func TestDeleteDeviceFromConsole_NoOp(t *testing.T) {
	t.Run("no-op when AuthEndpoint is empty", func(t *testing.T) {
		cmd := &DeactivateCmd{}
		ctx := &Context{}

		err := cmd.deleteDeviceFromConsole(ctx, "")
		assert.NoError(t, err)
	})

	t.Run("no-op when AuthEndpoint is relative", func(t *testing.T) {
		cmd := &DeactivateCmd{}
		ctx := &Context{}
		ctx.AuthEndpoint = "/api/v1/authorize"

		err := cmd.deleteDeviceFromConsole(ctx, "")
		assert.NoError(t, err)
	})
}

func TestDeleteDeviceFromConsole_WithToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/devices/test-guid", r.URL.Path)
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cmd := &DeactivateCmd{UUID: "test-guid"}
	ctx := &Context{}
	ctx.AuthToken = "my-token"
	ctx.AuthEndpoint = server.URL + "/api/v1/authorize"

	err := cmd.deleteDeviceFromConsole(ctx, "test-guid")
	assert.NoError(t, err)
}

func TestDeleteDeviceFromConsole_UUIDFromAMT(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/devices/amt-guid-456", r.URL.Path)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cmd := &DeactivateCmd{}
	ctx := &Context{}
	ctx.AuthToken = "token"
	ctx.AuthEndpoint = server.URL + "/api/v1/authorize"

	err := cmd.deleteDeviceFromConsole(ctx, "amt-guid-456")
	assert.NoError(t, err)
}

func TestDeleteDeviceFromConsole_CustomDevicesEndpoint(t *testing.T) {
	called := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++

		assert.Equal(t, "/custom/v2/devices/test-guid", r.URL.Path)
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cmd := &DeactivateCmd{UUID: "test-guid"}
	ctx := &Context{}
	ctx.AuthToken = "my-token"
	ctx.AuthEndpoint = server.URL + "/api/v1/authorize"
	ctx.DevicesEndpoint = server.URL + "/custom/v2/devices"

	err := cmd.deleteDeviceFromConsole(ctx, "test-guid")
	assert.NoError(t, err)
	assert.Equal(t, 1, called, "expected exactly one DELETE request")
}

func TestDeleteDeviceFromConsole_WithTokenAndDevicesEndpointOnly(t *testing.T) {
	called := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++

		assert.Equal(t, "/api/v1/devices/test-guid", r.URL.Path)
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cmd := &DeactivateCmd{}
	ctx := &Context{}
	ctx.AuthToken = "my-token"
	ctx.DevicesEndpoint = server.URL + "/api/v1/devices"

	err := cmd.deleteDeviceFromConsole(ctx, "test-guid")
	assert.NoError(t, err)
	assert.Equal(t, 1, called, "expected exactly one DELETE request")
}

func TestExecuteHttpConsoleDeactivate_PostDeactivationSync(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)

	mockWSMAN := mock.NewMockWSMANer(ctrl)

	unprovisioned := false

	mockWSMAN.EXPECT().Unprovision(1).DoAndReturn(func(int) (setupandconfiguration.Response, error) {
		unprovisioned = true

		return setupandconfiguration.Response{}, nil
	})

	var patchCount, deleteCount int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/devices":
			assert.True(t, unprovisioned, "PATCH sync should happen after deactivation")

			patchCount++

			assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/devices/test-guid":
			deleteCount++

			assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cmd := &DeactivateCmd{URL: server.URL}
	cmd.ControlMode = ControlModeACM
	cmd.WSMan = mockWSMAN

	ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
	ctx.AuthToken = "my-token"

	err := cmd.executeHttpConsoleDeactivate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, 1, patchCount, "expected one post-deactivation PATCH sync")
	assert.Equal(t, 1, deleteCount, "expected one device DELETE")
}

func TestExecuteHttpConsoleDeactivate_CustomDevicesEndpoint(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)

	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, nil)

	var patchCount, deleteCount int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/custom/v2/devices":
			patchCount++

			assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/custom/v2/devices/test-guid":
			deleteCount++

			assert.Equal(t, "Bearer my-token", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cmd := &DeactivateCmd{URL: server.URL}
	cmd.ControlMode = ControlModeACM
	cmd.WSMan = mockWSMAN

	ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
	ctx.AuthToken = "my-token"
	ctx.DevicesEndpoint = server.URL + "/custom/v2/devices"

	err := cmd.executeHttpConsoleDeactivate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, 1, patchCount, "expected one post-deactivation PATCH sync on custom endpoint")
	assert.Equal(t, 1, deleteCount, "expected one device DELETE on custom endpoint")
}

// A device missing from the console must not be recreated by the post-deactivation
// sync only for the following DELETE to remove it again.
func TestExecuteHttpConsoleDeactivate_MissingDeviceIsNotRecreated(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockAMT := mock.NewMockInterface(ctrl)
	mockAMT.EXPECT().GetUUID().Return("test-guid", nil)
	mockAMT.EXPECT().GetUPID().Return(nil, nil)
	mockAMT.EXPECT().GetOSDNSSuffix().Return("example.com", nil)

	mockWSMAN := mock.NewMockWSMANer(ctrl)

	mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, nil)

	var postCount, deleteCount int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/devices":
			// Device is absent from the console.
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices":
			postCount++

			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/devices/test-guid":
			deleteCount++

			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cmd := &DeactivateCmd{URL: server.URL}
	cmd.ControlMode = ControlModeACM
	cmd.WSMan = mockWSMAN

	ctx := &Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
	ctx.AuthToken = "my-token"

	err := cmd.executeHttpConsoleDeactivate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, 0, postCount, "missing device must not be re-registered before deletion")
	assert.Equal(t, 1, deleteCount, "expected one device DELETE")
}

func TestDeactivateCmd_setupTLSConfig_ControlModePaths(t *testing.T) {
	t.Run("TLS config in ACM with verification enabled", func(t *testing.T) {
		cmd := &DeactivateCmd{}
		cmd.LocalTLSEnforced = true
		cmd.ControlMode = ControlModeACM
		ctx := &Context{SkipAMTCertCheck: false}

		tlsConfig := cmd.setupTLSConfig(ctx)

		assert.NotNil(t, tlsConfig)
		assert.False(t, tlsConfig.InsecureSkipVerify)
	})

	t.Run("TLS config in pre-provisioning uses custom verifier", func(t *testing.T) {
		cmd := &DeactivateCmd{}
		cmd.LocalTLSEnforced = true
		cmd.ControlMode = 0
		ctx := &Context{
			SkipAMTCertCheck: false,
		}

		tlsConfig := cmd.setupTLSConfig(ctx)

		assert.NotNil(t, tlsConfig)
		assert.True(t, tlsConfig.InsecureSkipVerify)
		assert.NotNil(t, tlsConfig.VerifyPeerCertificate)
	})
}

// TestDeactivateCmd_ExecuteFullUnprovision covers the ACM full-unprovision path,
// including the HECI recovery fallback for a device stuck "in provisioning" whose
// mutual-TLS :16993 port blocks the WSMAN Unprovision (the AMT21 cleanup log).
func TestDeactivateCmd_ExecuteFullUnprovision(t *testing.T) {
	tlsCertRequired := &url.Error{
		Op:  "Post",
		URL: "https://localhost:16993/wsman",
		Err: errors.New("remote error: tls: certificate required"),
	}

	t.Run("WSMAN unprovision succeeds", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, nil)

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{})
		assert.NoError(t, err)
	})

	t.Run("in-provisioning device recovers over HECI when WSMAN fails", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, tlsCertRequired)

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(provisioningStateInProvisioning, nil)
		mockAMT.EXPECT().Unprovision().Return(0, nil)

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.NoError(t, err)
	})

	t.Run("HECI unprovision reporting a non-zero state falls through to stop-config", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, tlsCertRequired)

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(provisioningStateInProvisioning, nil)
		// Firmware rejected the request through the response state, not through
		// err. That must not read as success — the stop-config fallback still runs.
		mockAMT.EXPECT().Unprovision().Return(1, nil)
		mockAMT.EXPECT().StopConfiguration().Return(amt.StopConfigurationResponse{Status: "AMT_STATUS_SUCCESS"}, nil)

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.NoError(t, err)
	})

	t.Run("provisioned device does not fall back to HECI", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, errors.New("boom"))

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(2, nil) // post-provisioning
		// No Unprovision() expectation: HECI fallback must not run.

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.ErrorIs(t, err, utils.UnableToDeactivate)
	})

	t.Run("HECI unprovision rejection stops incomplete configuration", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, tlsCertRequired)

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(provisioningStateInProvisioning, nil)
		mockAMT.EXPECT().Unprovision().Return(-1, errors.New("invalid AMT mode"))
		mockAMT.EXPECT().StopConfiguration().Return(amt.StopConfigurationResponse{Status: "AMT_STATUS_SUCCESS"}, nil)

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.NoError(t, err)
	})

	t.Run("StopConfiguration rejection surfaces UnableToDeactivate", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, tlsCertRequired)

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(provisioningStateInProvisioning, nil)
		mockAMT.EXPECT().Unprovision().Return(-1, errors.New("invalid AMT mode"))
		mockAMT.EXPECT().StopConfiguration().Return(amt.StopConfigurationResponse{Status: "AMT_STATUS_INVALID_AMT_MODE"}, nil)

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.ErrorIs(t, err, utils.UnableToDeactivate)
	})

	t.Run("unreadable provisioning state keeps the WSMAN failure", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWSMAN := mock.NewMockWSMANer(ctrl)
		mockWSMAN.EXPECT().Unprovision(1).Return(setupandconfiguration.Response{}, errors.New("boom"))

		mockAMT := mock.NewMockInterface(ctrl)
		mockAMT.EXPECT().GetProvisioningState().Return(-1, errors.New("HECI busy"))
		// No Unprovision() expectation: cannot confirm the half-state, so no fallback.

		cmd := &DeactivateCmd{}
		cmd.WSMan = mockWSMAN

		err := cmd.executeFullUnprovision(&Context{AMTCommand: mockAMT})
		assert.ErrorIs(t, err, utils.UnableToDeactivate)
	})
}
