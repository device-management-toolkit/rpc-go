/*********************************************************************
 * Copyright (c) Intel Corporation 2021
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package rps

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/mkhi"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/pthi"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
)

var (
	MockPRSuccess = new(MockPasswordReaderSuccess)
	MockPRFail    = new(MockPasswordReaderFail)
)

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

// Mock the AMT Hardware
// MockAMT embeds upid.TEPInterface only to satisfy amt.Interface; TEP commands
// are unused here and panic if called.
type MockAMT struct {
	upid.TEPInterface
}

var (
	mebxDNSSuffix string
	osDNSSuffix   string = "osdns"
	controlMode   int    = 0
	err           error  = nil
	mode          int    = 0
)

func (c MockAMT) Initialize() error {
	return nil
}

func (c MockAMT) GetVersionDataFromME(key string, amtTimeout time.Duration) (string, error) {
	return "Version", nil
}

func (c MockAMT) GetChangeEnabled() (amt.ChangeEnabledResponse, error) {
	return amt.ChangeEnabledResponse(0x01), nil
}
func (c MockAMT) EnableAMT() error                   { return nil }
func (c MockAMT) DisableAMT() error                  { return nil }
func (c MockAMT) GetUUID() (string, error)           { return "123-456-789", nil }
func (c MockAMT) GetUUIDV2() (string, error)         { return "", nil }
func (c MockAMT) GetControlMode() (int, error)       { return controlMode, nil }
func (c MockAMT) GetProvisioningState() (int, error) { return 0, nil }
func (c MockAMT) GetControlModeV2() (int, error)     { return controlMode, nil }
func (c MockAMT) GetOSDNSSuffix() (string, error)    { return osDNSSuffix, nil }
func (c MockAMT) GetDNSSuffix() (string, error)      { return mebxDNSSuffix, nil }
func (c MockAMT) GetCertificateHashes() ([]amt.CertHashEntry, error) {
	return []amt.CertHashEntry{}, nil
}

func (c MockAMT) GetRemoteAccessConnectionStatus() (amt.RemoteAccessStatus, error) {
	return amt.RemoteAccessStatus{}, nil
}

func (c MockAMT) GetLANInterfaceSettings(useWireless bool) (amt.InterfaceSettings, error) {
	return amt.InterfaceSettings{}, nil
}

func (c MockAMT) GetLocalSystemAccount() (amt.LocalSystemAccount, error) {
	return amt.LocalSystemAccount{Username: "Username", Password: "Password"}, nil
}

func (c MockAMT) Unprovision() (int, error) {
	return mode, nil
}

func (c MockAMT) StartConfigurationHBased(amt.SecureHBasedParameters) (amt.SecureHBasedResponse, error) {
	return amt.SecureHBasedResponse{}, nil
}

func (c MockAMT) GetUPID() (*upid.UPID, error) {
	return nil, nil
}

func (c MockAMT) GetUPIDFullCertificateChain(_ upid.CertIndex) ([][]byte, error) {
	return nil, nil
}

func (c MockAMT) GetFlog() ([]byte, error) {
	return []byte{}, nil
}

func (c MockAMT) StopConfiguration() (amt.StopConfigurationResponse, error) {
	return amt.StopConfigurationResponse{}, nil
}

func (c MockAMT) GetCiraLog() (pthi.GetCiraLogResponse, error) {
	return pthi.GetCiraLogResponse{}, nil
}

func (c MockAMT) GetProvisioningLog() (pthi.ProvisioningLog, error) {
	return pthi.ProvisioningLog{}, nil
}

func (c MockAMT) GetFWCapabilities() (mkhi.FWCapabilities, error) {
	return 0, nil
}

func (c MockAMT) Close() error {
	return nil
}

var p Payload

func (c MockAMT) InitiateLMS() {}

func init() {
	p = Payload{}
	p.AMT = MockAMT{}
}

func TestCreatePayload(t *testing.T) {
	mebxDNSSuffix = "mebxdns"
	result, err := p.createPayload("", "", 0)
	assert.Equal(t, "Version", result.Version)
	assert.Equal(t, "Version", result.Build)
	assert.Equal(t, "Version", result.SKU)
	assert.Equal(t, "123-456-789", result.UUID)
	assert.Equal(t, "Username", result.Username)
	assert.Equal(t, "Password", result.Password)
	assert.Equal(t, 0, result.CurrentMode)
	assert.NotEmpty(t, result.Hostname)
	assert.Equal(t, "mebxdns", result.FQDN)
	assert.Equal(t, utils.ClientName, result.Client)
	assert.Len(t, result.CertificateHashes, 0)
	assert.NoError(t, err)
}

func TestCreatePayloadWithOSDNSSuffix(t *testing.T) {
	mebxDNSSuffix = ""
	result, err := p.createPayload("", "", 0)
	assert.NoError(t, err)
	assert.Equal(t, "osdns", result.FQDN)
}

func TestCreatePayloadWithDNSSuffix(t *testing.T) {
	result, err := p.createPayload("vprodemo.com", "", 0)
	assert.NoError(t, err)
	assert.Equal(t, "vprodemo.com", result.FQDN)
}

func TestCreatePayloadWithNODNSSuffix(t *testing.T) {
	mebxDNSSuffix = ""
	osDNSSuffix = ""
	err = errors.New("Nope")
	result, err := p.createPayload("", "", 0)
	assert.NoError(t, err)
	assert.Equal(t, "", result.FQDN)
}

func TestCreateActivationRequestNoDNSSuffixProvided(t *testing.T) {
	req := Request{
		Command: "method",
	}
	result, err := p.CreateMessageRequest(req)
	assert.NoError(t, err)
	assert.Equal(t, "method", result.Method)
	assert.Equal(t, "key", result.APIKey)
	assert.Equal(t, "ok", result.Status)
	assert.Equal(t, "ok", result.Message)
	assert.NotEmpty(t, result.Payload)
	assert.Equal(t, utils.ProtocolVersion, result.ProtocolVersion)
	assert.Equal(t, utils.ProjectVersion, result.AppVersion)
}

func TestCreateActivationRequestRequiresPasswordInConfiguredMode(t *testing.T) {
	controlMode = 1
	// No password provided -> should return MissingOrIncorrectPassword
	req := Request{Command: "method"}
	_, err := p.CreateMessageRequest(req)
	assert.Equal(t, utils.MissingOrIncorrectPassword, err)

	// Providing password succeeds
	req.Password = "password"
	result, err := p.CreateMessageRequest(req)
	assert.NoError(t, err)
	assert.NotEmpty(t, result.Payload)
}

func TestCreateActivationRequestWithPasswordShouldNotPrompt(t *testing.T) {
	controlMode = 1
	flags := Request{
		Command:  "method",
		Password: "password",
	}
	// Restore stdin right after the test.
	defer func() {
		controlMode = 0
	}()

	result, err := p.CreateMessageRequest(flags)
	msgPayload, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	payload := MessagePayload{}
	jsonErr := json.Unmarshal(msgPayload, &payload)

	assert.NoError(t, err)
	assert.NoError(t, decodeErr)
	assert.NoError(t, jsonErr)
	assert.NotEmpty(t, result.Payload)
	assert.Equal(t, "password", payload.Password)
}

func TestCreateActivationRequestWithDNSSuffix(t *testing.T) {
	req := Request{
		Command: "method",
		DNS:     "vprodemo.com",
	}
	result, err := p.CreateMessageRequest(req)
	assert.NoError(t, err)
	assert.Equal(t, "method", result.Method)
	assert.Equal(t, "key", result.APIKey)
	assert.Equal(t, "ok", result.Status)
	assert.Equal(t, "ok", result.Message)
	assert.Equal(t, utils.ProtocolVersion, result.ProtocolVersion)
	assert.Equal(t, utils.ProjectVersion, result.AppVersion)
}

func TestCreateActivationResponse(t *testing.T) {
	result := p.CreateMessageResponse([]byte("123"), "response")
	assert.Equal(t, "response", result.Method)
	assert.Equal(t, "key", result.APIKey)
	assert.Equal(t, "ok", result.Status)
	assert.Equal(t, "ok", result.Message)
	assert.NotEmpty(t, result.Payload)
	assert.Equal(t, utils.ProtocolVersion, result.ProtocolVersion)
	assert.Equal(t, utils.ProjectVersion, result.AppVersion)
}

func TestCreateMessageRequestIPConfiguration(t *testing.T) {
	flags := Request{
		IpConfiguration: IPConfiguration{
			IpAddress:    "192.168.1.1",
			Netmask:      "255.255.0.0",
			Gateway:      "192.168.1.0",
			PrimaryDns:   "8.8.8.8",
			SecondaryDns: "1.2.3.4",
		},
	}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	msgPayload := MessagePayload{}
	jsonErr := json.Unmarshal(decodedBytes, &msgPayload)
	assert.NoError(t, jsonErr)
	assert.Equal(t, flags.IpConfiguration, msgPayload.IPConfiguration)
}

func TestCreateMessageRequestCustomUUID(t *testing.T) {
	flags := Request{
		UUID: "12345678-1234-1234-1234-123456789012",
	}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	msgPayload := MessagePayload{}
	jsonErr := json.Unmarshal(decodedBytes, &msgPayload)
	assert.NoError(t, jsonErr)
	assert.Equal(t, flags.UUID, msgPayload.UUID)
}

func TestCreateMessageRequestCustomInvalidUUID(t *testing.T) {
	flags := Request{
		UUID: "00000000-0000-0000-0000-000000000000",
	}
	_, createErr := p.CreateMessageRequest(flags)
	assert.Error(t, createErr)
	assert.Equal(t, utils.InvalidUUID, createErr)
}

func TestCreateMessageRequestNoUUID(t *testing.T) {
	const expectedUUID = "123-456-789"

	flags := Request{}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	msgPayload := MessagePayload{}
	jsonErr := json.Unmarshal(decodedBytes, &msgPayload)
	assert.NoError(t, jsonErr)
	assert.Equal(t, expectedUUID, msgPayload.UUID)
}

func TestCreateMessageRequestHostnameInfo(t *testing.T) {
	flags := Request{
		HostnameInfo: HostnameInfo{
			DnsSuffixOS: "os.test.com",
			Hostname:    "test-hostname-012",
		},
	}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	msgPayload := MessagePayload{}
	jsonErr := json.Unmarshal(decodedBytes, &msgPayload)
	assert.NoError(t, jsonErr)
	assert.Equal(t, flags.HostnameInfo, msgPayload.HostnameInfo)
}

func TestCreateMessageRequestFriendlyName(t *testing.T) {
	expectedName := "friendlyName01"
	flags := Request{
		FriendlyName: expectedName,
	}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	var m map[string]interface{}

	unmarshalErr := json.Unmarshal(decodedBytes, &m)
	assert.NoError(t, unmarshalErr)
	assert.Equal(t, m["friendlyName"], expectedName)
}

func TestCreateMessageRequestWithoutFriendlyName(t *testing.T) {
	flags := Request{}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	var m map[string]interface{}

	unmarshalErr := json.Unmarshal(decodedBytes, &m)
	assert.NoError(t, unmarshalErr)

	_, isInMap := m["friendlyName"]
	assert.False(t, isInMap)
}

func TestCreateMessageRequestTLSTunnelFields(t *testing.T) {
	flags := Request{
		LocalTlsEnforced: true,
		TLSTunnel:        true,
	}
	result, createErr := p.CreateMessageRequest(flags)
	assert.NoError(t, createErr)
	assert.NotEmpty(t, result.Payload)
	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	msgPayload := MessagePayload{}
	jsonErr := json.Unmarshal(decodedBytes, &msgPayload)
	assert.NoError(t, jsonErr)
	assert.True(t, msgPayload.TLSEnforced)
	assert.True(t, msgPayload.TLSTunnel)
}

// MockAMTChangeEnabled returns a chosen STATE_INDEPENDENCE_IsChangeToAMTEnabled
// response, or an error, from GetChangeEnabled.
type MockAMTChangeEnabled struct {
	MockAMT
	value uint8
	err   error
}

func (c MockAMTChangeEnabled) GetChangeEnabled() (amt.ChangeEnabledResponse, error) {
	return amt.ChangeEnabledResponse(c.value), c.err
}

func TestCreatePayloadWeakAlgorithmsRemoved(t *testing.T) {
	tests := []struct {
		name     string
		value    uint8
		expected bool
	}{
		{name: "AMT 22 reports hardened crypto", value: 0xF2, expected: true},
		{name: "AMT 21 does not", value: 0xE2, expected: false},
		{name: "AMT 11 does not", value: 0x01, expected: false},
		// An older platform updated to hardened firmware still reports an old
		// AMT version, so the bit is the only signal and is forwarded as-is.
		{name: "older platform updated to hardened firmware", value: 0x12, expected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := Payload{AMT: MockAMTChangeEnabled{value: tt.value}}
			result, err := payload.createPayload("vprodemo.com", "", 0)
			assert.NoError(t, err)
			assert.NotNil(t, result.WeakAlgorithmsRemoved)
			assert.Equal(t, tt.expected, *result.WeakAlgorithmsRemoved)
		})
	}
}

// A failed capability probe must not fail activation.
func TestCreatePayloadChangeEnabledErrorIsNotFatal(t *testing.T) {
	payload := Payload{AMT: MockAMTChangeEnabled{value: 0xF2, err: errors.New("HECI unavailable")}}
	result, err := payload.createPayload("vprodemo.com", "", 0)
	assert.NoError(t, err)
	assert.Nil(t, result.WeakAlgorithmsRemoved)
}

func TestCreateMessageRequestWeakAlgorithmsRemovedReported(t *testing.T) {
	for _, tc := range []struct {
		value    uint8
		expected bool
	}{{value: 0xF2, expected: true}, {value: 0xE2, expected: false}} {
		payload := Payload{AMT: MockAMTChangeEnabled{value: tc.value}}
		result, err := payload.CreateMessageRequest(Request{})
		assert.NoError(t, err)

		decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
		assert.NoError(t, decodeErr)

		var serializedPayload map[string]any
		assert.NoError(t, json.Unmarshal(decodedBytes, &serializedPayload))
		assert.Equal(t, tc.expected, serializedPayload["weakAlgorithmsRemoved"])
	}
}

func TestCreateMessageRequestOmitsWeakAlgorithmsRemovedWhenProbeFails(t *testing.T) {
	payload := Payload{AMT: MockAMTChangeEnabled{err: errors.New("HECI unavailable")}}
	result, err := payload.CreateMessageRequest(Request{})
	assert.NoError(t, err)

	decodedBytes, decodeErr := base64.StdEncoding.DecodeString(result.Payload)
	assert.NoError(t, decodeErr)

	var serializedPayload map[string]any
	assert.NoError(t, json.Unmarshal(decodedBytes, &serializedPayload))
	assert.NotContains(t, serializedPayload, "weakAlgorithmsRemoved")
}

type MockAMTInvalidUUID struct {
	MockAMT
}

func (c MockAMTInvalidUUID) GetUUID() (string, error) {
	return "00000000-0000-0000-0000-000000000000", nil
}

func (c MockAMTInvalidUUID) GetFlog() ([]byte, error) {
	return []byte{}, nil
}

func TestCreateMessageRequestWithInvalidUUID(t *testing.T) {
	mockAMT := MockAMTInvalidUUID{}
	payload := Payload{
		AMT: mockAMT,
	}
	flags := Request{}
	_, createErr := payload.CreateMessageRequest(flags)
	assert.Error(t, createErr)
	assert.Equal(t, utils.InvalidUUID, createErr)
}

type MockAMTInvalidUUIDPattern struct {
	MockAMT
}

func (c MockAMTInvalidUUIDPattern) GetUUID() (string, error) {
	return "03000200-0400-0500-0006-000700080009", nil
}

func (c MockAMTInvalidUUIDPattern) GetFlog() ([]byte, error) {
	return []byte{}, nil
}

func TestCreateMessageRequestWithInvalidUUIDPattern(t *testing.T) {
	mockAMT := MockAMTInvalidUUIDPattern{}
	payload := Payload{
		AMT: mockAMT,
	}
	flags := Request{}
	_, createErr := payload.CreateMessageRequest(flags)
	assert.Error(t, createErr)
	assert.Equal(t, utils.InvalidUUID, createErr)
}

// MockAMTTEP is a TEP-capable CSME 21 device whose AMT voucher read returns
// state and voucherErr, counting reads in reads when it is set.
type MockAMTTEP struct {
	MockAMT
	state      *upid.TEPVoucherState
	voucherErr error
	reads      *int
}

func (c MockAMTTEP) GetVersionDataFromME(key string, _ time.Duration) (string, error) {
	if key == "AMT" {
		return "21.0.10", nil
	}

	return "Version", nil
}

func (c MockAMTTEP) GetFWCapabilities() (mkhi.FWCapabilities, error) {
	return mkhi.FWCapsTEP, nil
}

func (c MockAMTTEP) TEPGetVoucherStateByFeature(feature upid.TEPFeature) (*upid.TEPVoucherState, error) {
	if c.reads != nil {
		*c.reads++
	}

	if feature != upid.TEPFeatureAMT {
		return nil, errors.New("unexpected feature")
	}

	return c.state, c.voucherErr
}

// activeAMTVoucher is an active voucher whose owner credential is a SHA-384
// hash of a domain CA certificate.
func activeAMTVoucher() *upid.TEPVoucherState {
	state := &upid.TEPVoucherState{Context: upid.TEPOwnershipContext{
		OwnershipStatus: upid.TEPOwnershipActive,
		CredentialType:  upid.TEPCredentialTypeDomainCA,
		HashAlgorithm:   upid.TEPHashSHA384,
	}}

	for i := range upid.TEPHashSHA384.Size() {
		state.Context.OwnerCredentialHash[i] = byte(i)
	}

	return state
}

// decodePayload returns the JSON payload of message as a map.
func decodePayload(t *testing.T, message Message) map[string]any {
	t.Helper()

	decoded, err := base64.StdEncoding.DecodeString(message.Payload)
	assert.NoError(t, err)

	var payload map[string]any
	assert.NoError(t, json.Unmarshal(decoded, &payload))

	return payload
}

func TestCreateMessageRequestTEPOwnerCredential(t *testing.T) {
	wantHash := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"

	t.Run("active voucher is sent with activate", func(t *testing.T) {
		payload := Payload{AMT: MockAMTTEP{state: activeAMTVoucher()}}

		message, err := payload.CreateMessageRequest(Request{Command: utils.CommandActivate})
		assert.NoError(t, err)

		assert.Equal(t, map[string]any{
			"status":         "active",
			"credentialType": "domain-ca-cert",
			"hashAlgorithm":  "SHA-384",
			"hash":           wantHash,
		}, decodePayload(t, message)["tepOwnerCredential"])
	})

	t.Run("expired voucher is sent with its status", func(t *testing.T) {
		state := activeAMTVoucher()
		state.Context.OwnershipStatus = upid.TEPOwnershipExpired
		payload := Payload{AMT: MockAMTTEP{state: state}}

		message, err := payload.CreateMessageRequest(Request{Command: utils.CommandActivate})
		assert.NoError(t, err)

		credential, ok := decodePayload(t, message)["tepOwnerCredential"].(map[string]any)
		assert.True(t, ok)
		assert.Equal(t, "expired", credential["status"])
	})

	t.Run("other commands do not read the voucher", func(t *testing.T) {
		var reads int

		payload := Payload{AMT: MockAMTTEP{state: activeAMTVoucher(), reads: &reads}}

		message, err := payload.CreateMessageRequest(Request{Command: utils.CommandDeactivate})
		assert.NoError(t, err)
		assert.Zero(t, reads)
		assert.NotContains(t, decodePayload(t, message), "tepOwnerCredential")
	})

	t.Run("no voucher", func(t *testing.T) {
		payload := Payload{AMT: MockAMTTEP{voucherErr: upid.ErrTEPInvalidVoucher}}

		message, err := payload.CreateMessageRequest(Request{Command: utils.CommandActivate})
		assert.NoError(t, err)
		assert.NotContains(t, decodePayload(t, message), "tepOwnerCredential")
	})

	t.Run("failed voucher read does not fail activation", func(t *testing.T) {
		payload := Payload{AMT: MockAMTTEP{voucherErr: errors.New("heci timeout")}}

		message, err := payload.CreateMessageRequest(Request{Command: utils.CommandActivate})
		assert.NoError(t, err)
		assert.NotContains(t, decodePayload(t, message), "tepOwnerCredential")
	})

	t.Run("device without TEP", func(t *testing.T) {
		message, err := p.CreateMessageRequest(Request{Command: utils.CommandActivate})
		assert.NoError(t, err)
		assert.NotContains(t, decodePayload(t, message), "tepOwnerCredential")
	})
}
