/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package configure

import (
	"errors"
	"testing"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/environmentdetection"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/managementpresence"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/publickey"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/remoteaccess"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/userinitiatedconnection"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands"
	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func TestCIRACmd_Structure(t *testing.T) {
	cmd := CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
	assert.Equal(t, "mps123", cmd.MPSPassword)
	assert.Equal(t, "mps.example.com", cmd.MPSAddress)
	assert.Equal(t, "test-cert", cmd.MPSCert)
	assert.Equal(t, []string{"example.com"}, cmd.EnvironmentDetection)
}

func TestCIRACmd_Validate(t *testing.T) {
	tests := []struct {
		name        string
		cmd         CIRACmd
		wantErr     bool
		description string
		mockPass    string
		mockErr     error
	}{
		{
			name:        "all_fields_provided",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}},
			wantErr:     false,
			description: "should succeed when all fields are provided",
		},
		{
			name:        "prompt_mps_password",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}},
			wantErr:     false,
			description: "should prompt and set MPS password when missing",
			mockPass:    "prompted-mps",
		},
		{
			name:        "missing_mps_address",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}},
			wantErr:     true,
			description: "should fail when MPS address is missing",
		},
		{
			name:        "invalid_mps_address",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "invalid-url", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}},
			wantErr:     true,
			description: "should fail when MPS address is invalid",
		},
		{
			name:        "missing_mps_cert",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "", EnvironmentDetection: []string{"example.com"}},
			wantErr:     true,
			description: "should fail before clearing CIRA when the MPS cert is missing",
		},
		{
			name:        "empty_environment_detection",
			cmd:         CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{}},
			wantErr:     false,
			description: "should succeed and auto-generate environment detection",
		},
	}

	originalPR := utils.PR

	defer func() { utils.PR = originalPR }()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// mock password reader if needed
			utils.PR = &mockPasswordReader{password: tt.mockPass, err: tt.mockErr}

			err := tt.cmd.Validate()
			if tt.wantErr {
				assert.Error(t, err, tt.description)
			} else {
				assert.NoError(t, err, tt.description)

				if tt.name == "prompt_mps_password" {
					assert.Equal(t, "prompted-mps", tt.cmd.MPSPassword)
				}

				if tt.name == "empty_environment_detection" {
					assert.NotEmpty(t, tt.cmd.EnvironmentDetection)
					assert.NotEmpty(t, tt.cmd.EnvironmentDetection[0])
				}
			}
		})
	}
}

// Additional Validate tests for AMT password prompt & failures
// Password prompt logic for AMT now resides in global EnsureAMTPassword tests; only MPS password prompting retained elsewhere.

// mockPasswordReader implements utils.PasswordReader for tests
type mockPasswordReader struct {
	password string
	err      error
}

func (m *mockPasswordReader) ReadPassword() (string, error) { return m.password, m.err }

func (m *mockPasswordReader) ReadPasswordWithConfirmation(prompt, confirmPrompt string) (string, error) {
	return m.password, m.err
}

func TestCIRACmd_Run(t *testing.T) {
	t.Run("successful_cira_configuration", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (existing policies and MPS)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule calls
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)

		// Mock GetRemoteAccessPolicies (after adding rules)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{
			{}, // periodic policy
			{}, // user-initiated policy
		}, nil)

		// Mock PutRemoteAccessPolicyAppliesToMPS calls
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)

		// Mock RequestStateChangeCIRA
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, nil)

		// Mock GetEnvironmentDetectionSettings
		mockWSMAN.EXPECT().GetEnvironmentDetectionSettings().Return(environmentdetection.EnvironmentDetectionSettingDataResponse{
			ElementName:        "Environment Detection",
			InstanceID:         "env-id",
			DetectionAlgorithm: 1,
		}, nil)

		// Mock PutEnvironmentDetectionSettings
		mockWSMAN.EXPECT().PutEnvironmentDetectionSettings(gomock.Any()).Return(environmentdetection.EnvironmentDetectionSettingDataResponse{}, nil)

		err := cmd.Run(ctx)
		assert.NoError(t, err)
	})

	t.Run("device_not_activated", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 0, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "device is not activated")
	})

	t.Run("clear_cira_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		// Mock clearCIRA operations - simulate error
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return(nil, errors.New("clear cira error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to clear existing CIRA configuration")
	})

	t.Run("add_trusted_root_cert_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// The root cannot be added and the store listing is empty: the plain error is returned, nothing is cleared
		mockWSMAN.EXPECT().GetPublicKeyCerts().Return(nil, nil)

		// Mock AddTrustedRootCert to return an error (not the "already exists" error)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", errors.New("cert add error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to add trusted root certificate")
	})

	t.Run("add_trusted_root_cert_already_exists", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert to return "already exists" error (should continue)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", errors.New("Root Certificate already exists and must be removed before continuing"))

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule calls
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)

		// Mock GetRemoteAccessPolicies (after adding rules)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{
			{}, // periodic policy
			{}, // user-initiated policy
		}, nil)

		// Mock PutRemoteAccessPolicyAppliesToMPS calls
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)

		// Mock RequestStateChangeCIRA
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, nil)

		// Mock GetEnvironmentDetectionSettings
		mockWSMAN.EXPECT().GetEnvironmentDetectionSettings().Return(environmentdetection.EnvironmentDetectionSettingDataResponse{
			ElementName:        "Environment Detection",
			InstanceID:         "env-id",
			DetectionAlgorithm: 1,
		}, nil)

		// Mock PutEnvironmentDetectionSettings
		mockWSMAN.EXPECT().PutEnvironmentDetectionSettings(gomock.Any()).Return(environmentdetection.EnvironmentDetectionSettingDataResponse{}, nil)

		err := cmd.Run(ctx)
		assert.NoError(t, err) // Should continue despite "already exists" error
	})

	t.Run("add_mps_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS to return an error
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, errors.New("add mps error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to add MPS server")
	})

	t.Run("no_mps_found_after_add", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS) - return empty list
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no MPS found")
	})

	t.Run("add_remote_access_policy_rule_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{
			ConfigureBaseCmd: ConfigureBaseCmd{
				AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN},
			},
			MPSPassword:          "mps123",
			MPSAddress:           "mps.example.com",
			MPSCert:              "test-cert",
			EnvironmentDetection: []string{"example.com"},
		}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule to return an error
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, errors.New("policy rule error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to add periodic remote access policy rule")
	})

	t.Run("environment_detection_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule calls
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)

		// Mock GetRemoteAccessPolicies (after adding rules)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{
			{}, // periodic policy
			{}, // user-initiated policy
		}, nil)

		// Mock PutRemoteAccessPolicyAppliesToMPS calls
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)

		// Mock RequestStateChangeCIRA
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, nil)

		// Mock GetEnvironmentDetectionSettings to return an error
		mockWSMAN.EXPECT().GetEnvironmentDetectionSettings().Return(environmentdetection.EnvironmentDetectionSettingDataResponse{}, errors.New("env detection error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get environment detection settings")
	})

	t.Run("no_environment_detection_settings", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"auto-generated.com"}}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule calls
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)

		// Mock GetRemoteAccessPolicies (after adding rules)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{
			{}, // periodic policy
			{}, // user-initiated policy
		}, nil)

		// Mock PutRemoteAccessPolicyAppliesToMPS calls
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)

		// Mock RequestStateChangeCIRA
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, nil)

		// Mock GetEnvironmentDetectionSettings - environment detection is always configured
		mockWSMAN.EXPECT().GetEnvironmentDetectionSettings().Return(environmentdetection.EnvironmentDetectionSettingDataResponse{
			ElementName:        "Environment Detection",
			InstanceID:         "env-id",
			DetectionAlgorithm: 1,
		}, nil)

		// Mock PutEnvironmentDetectionSettings
		mockWSMAN.EXPECT().PutEnvironmentDetectionSettings(gomock.Any()).Return(environmentdetection.EnvironmentDetectionSettingDataResponse{}, nil)

		err := cmd.Run(ctx)
		assert.NoError(t, err) // Should succeed with auto-generated environment detection
	})

	t.Run("request_state_change_cira_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}

		ctx := &commands.Context{
			AMTCommand:  mockAMT,
			AMTPassword: "test-pass",
		}

		// Mock clearCIRA operations (successful)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)

		// Mock AddTrustedRootCert
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)

		// Mock AddMPS
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)

		// Mock GetMPSSAP (after adding MPS)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{
			{Name: "test-mps"},
		}, nil)

		// Mock AddRemoteAccessPolicyRule calls
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)

		// Mock GetRemoteAccessPolicies (after adding rules)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{
			{}, // periodic policy
			{}, // user-initiated policy
		}, nil)

		// Mock PutRemoteAccessPolicyAppliesToMPS calls
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)

		// Mock RequestStateChangeCIRA to return an error
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, errors.New("state change error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to enable CIRA")
	})

	// New tests for additional Run error branches and clearCIRA internals
	t.Run("add_user_initiated_policy_rule_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)

		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "test-mps"}}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, errors.New("user rule error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to add user-initiated remote access policy rule")
	})

	t.Run("get_remote_access_policies_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "test-mps"}}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return(nil, errors.New("rap error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get remote access policies")
	})

	t.Run("put_user_initiated_policy_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "test-mps"}}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{{}, {}}, nil)
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, errors.New("user policy put error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to configure MPS for user-initiated policy")
	})

	t.Run("put_periodic_policy_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "test-mps"}}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{{}, {}}, nil)
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil) // user-initiated success
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, errors.New("periodic policy put error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to configure MPS for periodic policy")
	})

	t.Run("put_environment_detection_settings_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "test-mps"}}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(2), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().AddRemoteAccessPolicyRule(remoteaccess.Trigger(0), "test-mps").Return(remoteaccess.AddRemoteAccessPolicyRuleResponse{}, nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{{}, {}}, nil)
		mockWSMAN.EXPECT().PutRemoteAccessPolicyAppliesToMPS(gomock.Any()).Return(remoteaccess.Body{}, nil).Times(2)
		mockWSMAN.EXPECT().RequestStateChangeCIRA().Return(userinitiatedconnection.RequestStateChange_OUTPUT{}, nil)
		mockWSMAN.EXPECT().GetEnvironmentDetectionSettings().Return(environmentdetection.EnvironmentDetectionSettingDataResponse{ElementName: "Environment Detection", InstanceID: "env-id", DetectionAlgorithm: 1}, nil)
		mockWSMAN.EXPECT().PutEnvironmentDetectionSettings(gomock.Any()).Return(environmentdetection.EnvironmentDetectionSettingDataResponse{}, errors.New("env put error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to configure environment detection settings")
	})

	t.Run("get_mpssap_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{}, nil)
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().AddMPS("mps123", "mps.example.com", 4433).Return(remoteaccess.AddMpServerResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return(nil, errors.New("mpssap error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get MPS SAP")
	})

	t.Run("clear_cira_remove_policy_rules_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{{}}, nil)
		mockWSMAN.EXPECT().RemoveRemoteAccessPolicyRules().Return(errors.New("remove rap rules error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to clear existing CIRA configuration")
	})

	t.Run("clear_cira_remove_mpssap_error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}}
		ctx := &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}

		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil)
		mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return([]remoteaccess.RemoteAccessPolicyAppliesToMPSResponse{}, nil)
		mockWSMAN.EXPECT().GetMPSSAP().Return([]managementpresence.ManagementRemoteResponse{{Name: "mps1"}}, nil)
		mockWSMAN.EXPECT().RemoveMPSSAP("mps1").Return(errors.New("remove mps error"))

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to clear existing CIRA configuration")
	})
}

func TestValidateURL_Strict(t *testing.T) {
	cmd := &CIRACmd{}

	cases := []struct {
		in      string
		wantErr bool
	}{
		{"invalid", true},
		{"https://invalid", true},
		{"192.168.10.1", false},
		{"https://valid.net", true},
		{"valid.net", false},
		{"valid.net:443", false},
		{"http://valid.net:443", true},
		{"bad_char$.com", true},
	}
	for _, c := range cases {
		err := cmd.validateURL(c.in)
		if c.wantErr && err == nil {
			t.Errorf("expected error for input %q", c.in)
		}

		if !c.wantErr && err != nil {
			t.Errorf("unexpected error for input %q: %v", c.in, err)
		}
	}
}

func TestCIRACmd_Run_CertificateStoreFull(t *testing.T) {
	roots := []publickey.RefinedPublicKeyCertificateResponse{
		{InstanceID: "Intel(r) AMT Certificate: Handle: 0", Subject: "CN=system", TrustedRootCertificate: true, ReadOnlyCertificate: true},
		{InstanceID: "Intel(r) AMT Certificate: Handle: 1", Subject: "CN=old-mps-1", Issuer: "CN=old-mps-1", TrustedRootCertificate: true},
		{InstanceID: "Intel(r) AMT Certificate: Handle: 2", Subject: "CN=old-mps-2", Issuer: "CN=old-mps-2", TrustedRootCertificate: true},
		{InstanceID: "Intel(r) AMT Certificate: Handle: 3", Subject: "CN=client", TrustedRootCertificate: false},
	}
	full := errors.New("non-zero return code: 23")

	newCmd := func(t *testing.T, deleteCert string) (*CIRACmd, *mock.MockWSMANer, *commands.Context) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockAMT := mock.NewMockInterface(ctrl)
		mockWSMAN := mock.NewMockWSMANer(ctrl)
		cmd := &CIRACmd{ConfigureBaseCmd: ConfigureBaseCmd{AMTBaseCmd: commands.AMTBaseCmd{ControlMode: 1, WSMan: mockWSMAN}}, MPSPassword: "mps123", MPSAddress: "mps.example.com", MPSCert: "test-cert", EnvironmentDetection: []string{"example.com"}, DeleteCert: deleteCert}

		return cmd, mockWSMAN, &commands.Context{AMTCommand: mockAMT, AMTPassword: "test-pass"}
	}

	t.Run("store_full_without_choice_keeps_existing_configuration", func(t *testing.T) {
		orig := selectRootToDelete
		selectRootToDelete = func([]userRoot) int { return -1 }

		defer func() { selectRootToDelete = orig }()

		cmd, mockWSMAN, ctx := newCmd(t, "")
		// nothing is cleared, nothing is deleted
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", full)
		mockWSMAN.EXPECT().GetPublicKeyCerts().Return(roots, nil)

		err := cmd.Run(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to add trusted root certificate")
		assert.Contains(t, err.Error(), "holds 2 user trusted root")
		assert.Contains(t, err.Error(), "--deleteCert")
	})

	t.Run("delete_cert_flag_deletes_and_retries", func(t *testing.T) {
		cmd, mockWSMAN, ctx := newCmd(t, "Intel(r) AMT Certificate: Handle: 2")
		gomock.InOrder(
			mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", full),
			mockWSMAN.EXPECT().GetPublicKeyCerts().Return(roots, nil),
			mockWSMAN.EXPECT().DeletePublicCert("Intel(r) AMT Certificate: Handle: 2").Return(nil),
			mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil),
			// the existing configuration is cleared only after the root was added; stop there
			mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return(nil, errors.New("stop here")),
		)

		err := cmd.Run(ctx)
		assert.ErrorContains(t, err, "failed to clear existing CIRA configuration")
	})

	t.Run("delete_cert_flag_with_unknown_or_readonly_id_is_rejected", func(t *testing.T) {
		cmd, mockWSMAN, ctx := newCmd(t, "Intel(r) AMT Certificate: Handle: 0")
		mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", full)
		mockWSMAN.EXPECT().GetPublicKeyCerts().Return(roots, nil)

		err := cmd.Run(ctx)
		assert.ErrorContains(t, err, "is not one of the stored user trusted roots")
	})

	t.Run("interactive_choice_deletes_selected_root", func(t *testing.T) {
		orig := selectRootToDelete
		selectRootToDelete = func(r []userRoot) int {
			assert.Len(t, r, 2)

			return 0
		}

		defer func() { selectRootToDelete = orig }()

		cmd, mockWSMAN, ctx := newCmd(t, "")
		gomock.InOrder(
			mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("", full),
			mockWSMAN.EXPECT().GetPublicKeyCerts().Return(roots, nil),
			mockWSMAN.EXPECT().DeletePublicCert("Intel(r) AMT Certificate: Handle: 1").Return(nil),
			mockWSMAN.EXPECT().AddTrustedRootCert("test-cert").Return("cert-handle", nil),
			mockWSMAN.EXPECT().GetRemoteAccessPolicies().Return(nil, errors.New("stop here")),
		)

		err := cmd.Run(ctx)
		assert.ErrorContains(t, err, "failed to clear existing CIRA configuration")
	})
}
