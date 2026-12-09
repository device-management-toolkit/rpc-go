/*********************************************************************
 * Copyright (c) Intel Corporation 2021
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package rps

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
)

type Payload struct {
	AMT amt.Interface
}

// Message is used for tranferring messages between RPS and RPC
type Message struct {
	Method          string `json:"method"`
	APIKey          string `json:"apiKey"`
	AppVersion      string `json:"appVersion"`
	ProtocolVersion string `json:"protocolVersion"`
	Status          string `json:"status"`
	Message         string `json:"message"`
	Fqdn            string `json:"fqdn"`
	Payload         string `json:"payload"`
	TenantID        string `json:"tenantId"`
	TLSSessionID    string `json:"tlsSessionId,omitempty"`
	StreamClosed    bool   `json:"streamClosed,omitempty"`
}

// Status Message is used for displaying and parsing status messages from RPS
type StatusMessage struct {
	Status           string `json:"Status,omitempty"`
	Network          string `json:"Network,omitempty"`
	CIRAConnection   string `json:"CIRAConnection,omitempty"`
	TLSConfiguration string `json:"TLSConfiguration,omitempty"`
}

// MessagePayload struct is used for the initial request to RPS to activate or manage a device
type MessagePayload struct {
	Version           string          `json:"ver"`
	Build             string          `json:"build"`
	SKU               string          `json:"sku"`
	Features          string          `json:"features"`
	UUID              string          `json:"uuid"`
	Username          string          `json:"username"`
	Password          string          `json:"password"`
	CurrentMode       int             `json:"currentMode"`
	Hostname          string          `json:"hostname"`
	FQDN              string          `json:"fqdn"`
	Client            string          `json:"client"`
	CertificateHashes []string        `json:"certHashes"`
	IPConfiguration   IPConfiguration `json:"ipConfiguration"`
	HostnameInfo      HostnameInfo    `json:"hostnameInfo"`
	FriendlyName      string          `json:"friendlyName,omitempty"`
	TLSEnforced       bool            `json:"tlsEnforced,omitempty"`
	TLSTunnel         bool            `json:"tlsTunnel,omitempty"`
	LMSInstalled      bool            `json:"lmsInstalled,omitempty"`
	// WeakAlgorithmsRemoved reports whether the firmware has dropped AES-128,
	// SHA-256, RSA-2K and ECC-256. RPS selects its certificate crypto policy
	// from this rather than inferring it from the AMT version. Nil means the
	// capability probe failed; successful probes report true or false.
	WeakAlgorithmsRemoved *bool `json:"weakAlgorithmsRemoved,omitempty"`
	// TEPOwnerCredential is sent with activate requests when CSME holds a TEP
	// ownership voucher for AMT.
	TEPOwnerCredential *TEPOwnerCredential `json:"tepOwnerCredential,omitempty"`
}

// TEPOwnerCredential is the owner credential of CSME's TEP ownership voucher
// for AMT. While the voucher is active, AMT accepts a provisioning certificate
// chain only if one of its certificates hashes to Hash, so RPS uses it to pick
// the provisioning certificate.
type TEPOwnerCredential struct {
	// Status is the voucher's ownership status: "active", "expired",
	// "suspended" or "update".
	Status string `json:"status"`
	// CredentialType is the certificate Hash refers to: "domain-ca-cert" (a CA
	// in the chain, which must carry the TEP owner CA policy
	// 2.16.840.1.113741.1.2.5.10) or "leaf-cert".
	CredentialType string `json:"credentialType"`
	// HashAlgorithm is "SHA-256", "SHA-384", "SHA-512" or "SHA-224".
	HashAlgorithm string `json:"hashAlgorithm"`
	// Hash is the hash of the DER certificate, in lowercase hex.
	Hash string `json:"hash"`
}

// MethodTLSData is the method type for TLS tunnel data passthrough
const MethodTLSData = "tls_data"

// MethodConnectionReset notifies RPS that the LMS connection was closed and needs to be re-established
const MethodConnectionReset = "connection_reset"

// MethodPortSwitch is sent by RPS to tell rpc-go to switch LMS to a TLS port
const MethodPortSwitch = "port_switch"

// MethodPortSwitchAck is sent by rpc-go to confirm it has reconnected on the TLS port
const MethodPortSwitchAck = "port_switch_ack"

const statusOK = "ok"

// PortSwitchPayload is the JSON payload from RPS's port_switch message
type PortSwitchPayload struct {
	Port     string `json:"port"`
	RootCert string `json:"rootCert"`
	Delay    int    `json:"delay"`
}

func NewPayload() Payload {
	return Payload{
		AMT: amt.NewAMTCommand(),
	}
}

// createPayload gathers data from ME to assemble required information for sending to the server
func (p Payload) createPayload(dnsSuffix, hostname string, amtTimeout time.Duration) (MessagePayload, error) {
	payload := MessagePayload{}

	var err error

	wired, err := p.AMT.GetLANInterfaceSettings(false)
	if err != nil {
		return payload, err
	}

	if wired.LinkStatus != "up" {
		log.Warn("link status is down, unable to activate AMT in Admin Control Mode (ACM)")
	}

	payload.Version, err = p.AMT.GetVersionDataFromME("AMT", amtTimeout)
	if err != nil {
		return payload, err
	}

	payload.Build, err = p.AMT.GetVersionDataFromME("Build Number", amtTimeout)
	if err != nil {
		return payload, err
	}

	payload.SKU, err = p.AMT.GetVersionDataFromME("Sku", amtTimeout)
	if err != nil {
		return payload, err
	}

	payload.Features = utils.DecodeAMTFeatures(payload.Version, payload.SKU)

	payload.UUID, err = p.AMT.GetUUID()
	if err != nil {
		return payload, err
	}

	// Validate UUID is not a known invalid value
	if utils.IsKnownInvalidUUID(payload.UUID) {
		return payload, utils.InvalidUUID
	}

	payload.CurrentMode, err = p.AMT.GetControlMode()
	if err != nil {
		return payload, err
	}

	// Capability probe, not a provisioning prerequisite: a failure here must not
	// abort activation. Leaving WeakAlgorithmsRemoved nil omits the field, which
	// RPS interprets as weak algorithms being present.
	if changeEnabled, cerr := p.AMT.GetChangeEnabled(); cerr != nil {
		log.Warnf("AMT crypto capability: query failed (%v), assuming weak algorithms present", cerr)
	} else {
		weakAlgorithmsRemoved := changeEnabled.AreWeakAlgorithmsRemoved()
		payload.WeakAlgorithmsRemoved = &weakAlgorithmsRemoved

		state := "present"
		if weakAlgorithmsRemoved {
			state = "removed"
		}

		// A clear bit on firmware that predates the field is not a report. The
		// value is used either way - the hardening can be backported to an older
		// platform, so a set bit is always believed - but the distinction matters
		// when reading this log.
		source := "reported"
		if !weakAlgorithmsRemoved && !changeEnabled.IsNewInterfaceVersion() {
			source = "assumed"
		}

		log.Infof("AMT crypto capability (0x%02X): weak algorithms %s, %s",
			uint8(changeEnabled), state, source)
	}

	lsa, err := p.AMT.GetLocalSystemAccount()
	if err != nil {
		return payload, err
	}

	payload.Username = lsa.Username
	payload.Password = lsa.Password

	if hostname != "" {
		payload.Hostname = hostname
	} else {
		payload.Hostname, err = os.Hostname()
		if err != nil {
			return payload, err
		}
	}

	payload.Client = utils.ClientName

	hashes, err := p.AMT.GetCertificateHashes()
	if err != nil {
		return payload, err
	}

	for _, v := range hashes {
		payload.CertificateHashes = append(payload.CertificateHashes, v.Hash)
	}

	if dnsSuffix != "" {
		payload.FQDN = dnsSuffix
	} else {
		payload.FQDN, _ = p.AMT.GetDNSSuffix()
		// Trim whitespace and a trailing . because MEBx may not allow
		// unsetting the DNS suffix entry by setting it to an empty string
		payload.FQDN = strings.TrimSuffix(strings.TrimSpace(payload.FQDN), ".")
		if payload.FQDN == "" {
			payload.FQDN, _ = p.AMT.GetOSDNSSuffix()
		}

		if payload.FQDN == "" {
			log.Warn("DNS suffix is empty, unable to activate AMT in admin Control Mode (ACM)")
		}
	}

	return payload, nil
}

// CreateMessageRequest is used for assembling the message to request activation of a device
func (p Payload) CreateMessageRequest(req Request) (Message, error) {
	message := Message{
		Method:          req.Command,
		APIKey:          "key",
		AppVersion:      utils.ProjectVersion,
		ProtocolVersion: utils.ProtocolVersion,
		Status:          statusOK,
		Message:         statusOK,
		TenantID:        req.TenantID,
	}

	payload, err := p.createPayload(req.DNS, req.Hostname, req.AMTTimeoutDuration)
	if err != nil {
		return message, err
	}

	if req.Command == utils.CommandActivate {
		payload.TEPOwnerCredential = p.tepOwnerCredential(payload.Version)
	}

	payload.IPConfiguration = req.IpConfiguration
	payload.HostnameInfo = req.HostnameInfo

	if req.UUID != "" {
		if utils.IsKnownInvalidUUID(req.UUID) {
			return message, utils.InvalidUUID
		}

		payload.UUID = req.UUID
	}

	// Update with AMT password for activated devices
	if payload.CurrentMode != 0 {
		// When device is already configured, RPC expects an AMT password to be provided
		if req.Password == "" {
			return message, utils.MissingOrIncorrectPassword
		}

		payload.Password = req.Password
	}

	payload.FriendlyName = req.FriendlyName
	payload.TLSEnforced = req.LocalTlsEnforced
	payload.TLSTunnel = req.TLSTunnel
	payload.LMSInstalled = utils.DetectLMS(req.LocalTlsEnforced)
	log.Debugf("sending lmsInstalled=%v tlsTunnel=%v in initial payload to RPS", payload.LMSInstalled, payload.TLSTunnel)

	// convert struct to json
	data, err := json.Marshal(payload)
	if err != nil {
		return message, err
	}

	message.Payload = base64.StdEncoding.EncodeToString(data)

	return message, nil
}

// CreateMessageResponse is used for creating a response to the server
func (p Payload) CreateMessageResponse(payload []byte, method string) Message {
	return Message{
		Method:          method,
		APIKey:          "key",
		AppVersion:      utils.ProjectVersion,
		ProtocolVersion: utils.ProtocolVersion,
		Status:          statusOK,
		Message:         statusOK,
		Payload:         base64.StdEncoding.EncodeToString(payload),
	}
}

// tepOwnerCredential returns the owner credential of CSME's TEP ownership
// voucher for AMT, or nil when CSME holds none. A failed read is logged and
// also returns nil, so RPS matches the provisioning certificate as it does
// without a voucher.
func (p Payload) tepOwnerCredential(amtVersion string) *TEPOwnerCredential {
	voucher, err := amt.TEPVoucher(p.AMT, amtVersion, upid.TEPFeatureAMT)
	if err != nil {
		log.Warn("TEP: the AMT owner credential is not sent to RPS: ", err)

		return nil
	}

	if voucher == nil {
		return nil
	}

	credential := &TEPOwnerCredential{
		Status:         voucher.OwnershipStatus.String(),
		CredentialType: voucher.CredentialType.String(),
		HashAlgorithm:  voucher.HashAlgorithm.String(),
		Hash:           hex.EncodeToString(voucher.Credential()),
	}

	log.Infof("TEP: sending the %s AMT owner credential (%s %s) to RPS", credential.Status, credential.HashAlgorithm, credential.Hash)

	return credential
}
