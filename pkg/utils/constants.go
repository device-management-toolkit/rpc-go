/*********************************************************************
 * Copyright (c) Intel Corporation 2021
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package utils

import "time"

type ReturnCode int

var (
	ProjectVersion string = "Development Build"
	BuildDate      string = "unknown"
	BuildCommit    string = "unknown"
)

// LMS probe timings. Typed as durations so call sites use them directly rather
// than re-deriving the unit from a comment.
const (
	// LMSRecoveryBudget bounds the wall-clock time SetupWsmanClient keeps retrying
	// the LMS dial before giving up. A refused connection (LMS genuinely down)
	// fails fast and does not consume the budget; only a dial that times out or is
	// accepted-then-dropped (LMS up but its TLS port stack restarting, e.g. right
	// after activation) is retried. While LMS is up it owns /dev/mei0, so falling
	// back to LME-over-HECI would only contend for the MEI and fail with "device
	// or resource busy" - the caller waits out the restart on the LMS path instead.
	LMSRecoveryBudget = 30 * time.Second
	// LMSProbeRetryDelay is the wait between LMS dial retries.
	LMSProbeRetryDelay = 1 * time.Second
)

const (
	// ProjectName is the name of the executable
	ProjectName = "rpc"
	// ProjectVersion is the full version of this executable
	ProtocolVersion = "4.0.0"
	// ClientName is the name of the exectable
	ClientName = "RPC"

	// LMSAddress is the address used to connect to LMS. It is the literal loopback
	// IP rather than "localhost" because LMS only ever listens on loopback and the
	// dial must not go through host resolution: on some managed devices
	// "localhost" resolves via DNS to rotating routable corporate IPs (observed:
	// 10.49.x / 10.99.x), and dialing those times out, is misread as "LMS up but
	// restarting", and blocks the HECI fallback. Dialing 127.0.0.1 sidesteps
	// resolution entirely.
	//
	// This must stay the same value the LMS probe dials — a probe against loopback
	// while the WSMAN client targets a resolved name would confirm one endpoint and
	// then talk to another.
	LMSAddress = "127.0.0.1"
	// LMSPort is used for determining what port to connect to LMS on
	LMSPort    = "16992"
	LMSTLSPort = "16993"

	AMTUserName = "admin"

	// MPSServerMaxLength is the max length of the servername
	MPSServerMaxLength = 256

	// LMSConnectionTimeout is the maximum wait for LMS TCP connection setup.
	LMSConnectionTimeout    = 5    // seconds
	LMSDialerTimeout        = 5    // seconds
	HeciReadTimeout         = 3    // seconds
	HeciRetryDelay          = 1500 // milliseconds
	HeciReinitDelay         = 300  // milliseconds
	HeciReopenSettleDelay   = 50   // milliseconds
	HeciConnectRetryBackoff = 750  // milliseconds
	WebSocketTimeout        = 60   // seconds
	AMTResponseTimeout      = 4    // seconds

	// LMEChannelOpenTimeout bounds the wait for APF_CHANNEL_OPEN_CONFIRMATION
	// before a Listen goroutine that never signals Done() is abandoned. It is a
	// safety net only: the happy path returns the moment the handshake WaitGroup
	// drains, so this value never affects timing on a healthy session. Kept at
	// the hardware-validated HeciReadTimeout + 15 (=18s) - do not lower it
	// without on-hardware validation; it only ever costs latency on a wedged
	// listener, never on the happy path.
	LMEChannelOpenTimeout = HeciReadTimeout + 15 // seconds
	// TLSTunnelResponseTimeout bounds how long the RPS loop waits for AMT's
	// response to a forwarded message while the TLS tunnel is active; AMT can
	// take 60+ seconds to restart its TLS subsystem after a port switch, so this
	// is deliberately well above the non-tunnel AMTResponseTimeout.
	TLSTunnelResponseTimeout = 90 // seconds
	// LMEPortSwitchMaxRetries and LMEPortSwitchRetryDelay bound the LMS reconnect
	// probe issued after an AMT TLS port switch (16992 -> 16993) while the AMT
	// TLS subsystem is still settling on the new port.
	LMEPortSwitchMaxRetries = 5
	LMEPortSwitchRetryDelay = 5 // seconds

	HelpHeader = "\nRemote Provisioning Client (RPC) - used for activation, deactivation, maintenance and status of AMT\n\n"

	CommandActivate    = "activate"
	CommandAMTInfo     = "amtinfo"
	CommandDeactivate  = "deactivate"
	CommandMaintenance = "maintenance"
	CommandVersion     = "version"
	CommandConfigure   = "configure"

	SubCommandAddWifiSettings     = "addwifisettings"
	SubCommandWireless            = "wireless"
	SubCommandAddEthernetSettings = "wiredsettings"
	SubCommandWired               = "wired"
	SubCommandEnableWifiPort      = "enablewifiport"
	SubCommandSetMEBx             = "mebx"
	SubCommandConfigureTLS        = "tls"
	SubCommandChangePassword      = "changepassword"
	SubCommandChangeAMTPassword   = "amtpassword"
	SubCommandSyncDeviceInfo      = "syncdeviceinfo"
	SubCommandSyncClock           = "syncclock"
	SubCommandSyncTime            = "synctime"
	SubCommandSyncHostname        = "synchostname"
	SubCommandSyncIP              = "syncip"
	SubCommandSetAMTFeatures      = "amtfeatures"
	SubCommandEnableAMT           = "enableamt"
	SubCommandDisableAMT          = "disableamt"
	SubCommandCIRA                = "cira"

	activationFailedMessage = "ActivationFailed"

	// Return Codes
	Success ReturnCode = 0
)

// (1-99) General Errors

// (1-19) Basic errors outside of Device Management Toolkit
var (
	IncorrectPermissions  = CustomError{Code: 1, Message: "IncorrectPermissions"}
	HECIDriverNotDetected = CustomError{Code: 2, Message: "HECIDriverNotDetected"}
	AmtNotDetected        = CustomError{Code: 3, Message: "AmtNotDetected"}
	AmtNotReady           = CustomError{Code: 4, Message: "AmtNotReady"}
	HelpRequested         = CustomError{Code: 5, Message: "flag: help requested"}
	AmtStatusUnknown      = CustomError{Code: 6, Message: "AmtStatusUnknown"}
	GenericFailure        = CustomError{Code: 10, Message: "GenericFailure"}
)

// (20-69) Input errors to RPC
var (
	MissingOrIncorrectURL              = CustomError{Code: 20, Message: "MissingOrIncorrectURL"}
	MissingOrIncorrectProfile          = CustomError{Code: 21, Message: "MissingOrIncorrectProfile"}
	ServerCerificateVerificationFailed = CustomError{Code: 22, Message: "ServerCerificateVerificationFailed"}
	MissingOrIncorrectPassword         = CustomError{Code: 23, Message: "MissingOrIncorrectPassword"}
	MissingDNSSuffix                   = CustomError{Code: 24, Message: "MissingDNSSuffix"}
	MissingHostname                    = CustomError{Code: 25, Message: "MissingHostname"}
	MissingProxyAddressAndPort         = CustomError{Code: 26, Message: "MissingProxyAddressAndPort"}
	MissingOrIncorrectStaticIP         = CustomError{Code: 27, Message: "MissingOrIncorrectStaticIP"}
	IncorrectCommandLineParameters     = CustomError{Code: 28, Message: "IncorrectCommandLineParameters"}
	MissingOrIncorrectNetworkMask      = CustomError{Code: 29, Message: "MissingOrIncorrectNetworkMask"}
	MissingOrIncorrectGateway          = CustomError{Code: 30, Message: "MissingOrIncorrectGateway"}
	MissingOrIncorrectPrimaryDNS       = CustomError{Code: 31, Message: "MissingOrIncorrectPrimaryDNS"}
	MissingOrIncorrectSecondaryDNS     = CustomError{Code: 32, Message: "MissingOrIncorrectSecondaryDNS"}
	InvalidParameterCombination        = CustomError{Code: 33, Message: "InvalidParameterCombination"}
	FailedReadingConfiguration         = CustomError{Code: 34, Message: "FailedReadingConfiguration"}
	MissingOrInvalidConfiguration      = CustomError{Code: 35, Message: "MissingOrInvalidConfiguration"}
	InvalidUserInput                   = CustomError{Code: 36, Message: "InvalidUserInput"}
	InvalidUUID                        = CustomError{Code: 37, Message: "InvalidUUID"}
	PasswordsDoNotMatch                = CustomError{Code: 38, Message: "PasswordsDoNotMatch"}
)

// (70-99) Connection Errors
var (
	RPSAuthenticationFailed         = CustomError{Code: 70, Message: "RPSAuthenticationFailed"}
	AMTConnectionFailed             = CustomError{Code: 71, Message: "AMTConnectionFailed"}
	OSNetworkInterfacesLookupFailed = CustomError{Code: 72, Message: "OSNetworkInterfacesLookupFailed"}
)

// (100-149) Activation, and configuration errors
var (
	AMTAuthenticationFailed           = CustomError{Code: 100, Message: "AMTAuthenticationFailed"}
	WSMANMessageError                 = CustomError{Code: 101, Message: "WSMANMessageError"}
	ActivationFailed                  = CustomError{Code: 102, Message: activationFailedMessage}
	NetworkConfigurationFailed        = CustomError{Code: 103, Message: "NetworkConfigurationFailed"}
	CIRAConfigurationFailed           = CustomError{Code: 104, Message: "CIRAConfigurationFailed"}
	TLSConfigurationFailed            = CustomError{Code: 105, Message: "TLSConfigurationFailed"}
	WiFiConfigurationFailed           = CustomError{Code: 106, Message: "WiFiConfigurationFailed"}
	AMTFeaturesConfigurationFailed    = CustomError{Code: 107, Message: "AMTFeaturesConfigurationFailed"}
	Ieee8021xConfigurationFailed      = CustomError{Code: 108, Message: "Ieee8021xConfigurationFailed"}
	UnableToDeactivate                = CustomError{Code: 109, Message: "UnableToDeactivate"}
	DeactivationFailed                = CustomError{Code: 110, Message: "DeactivationFailed"}
	UnableToActivate                  = CustomError{Code: 111, Message: "UnableToActivate"}
	WifiConfigurationWithWarnings     = CustomError{Code: 112, Message: "WifiConfigurationWithWarnings"}
	UnmarshalMessageFailed            = CustomError{Code: 113, Message: "UnmarshalMessageFailed"}
	DeleteConfigsFailed               = CustomError{Code: 114, Message: "DeleteConfigsFailed"}
	DeviceNotActivated                = CustomError{Code: 115, Message: "DeviceNotActivated", Details: "device is not activated to configure. Please activate the device first"}
	MissingOrIncorrectWifiProfileName = CustomError{Code: 116, Message: "MissingOrIncorrectWifiProfileName"}
	MissingIeee8021xConfiguration     = CustomError{Code: 117, Message: "MissingIeee8021xConfiguration"}
	SetMEBXPasswordFailed             = CustomError{Code: 118, Message: "SetMEBXPasswordFailed"}
	ChangeAMTPasswordFailed           = CustomError{Code: 119, Message: "ChangeAMTPasswordFailed"}
	UnableToConfigure                 = CustomError{Code: 120, Message: "UnableToConfigure"}
	ActivationFailedDecode64          = CustomError{Code: 121, Message: activationFailedMessage, Details: "failed to decode the certificate from Base64 format"}
	ActivationFailedWrongCertPass     = CustomError{Code: 122, Message: activationFailedMessage, Details: "provisioning cert password incorrect"}
	ActivationFailedInvalidProvCert   = CustomError{Code: 123, Message: activationFailedMessage, Details: "invalid provisioning certificate"}
	ActivationFailedNoCertFound       = CustomError{Code: 124, Message: activationFailedMessage, Details: "no certificates found"}
	ActivationFailedNoPrivKeys        = CustomError{Code: 125, Message: activationFailedMessage, Details: "no private keys found"}
	ActivationFailedNoRootCertFound   = CustomError{Code: 126, Message: activationFailedMessage, Details: "root certificate not found in the pfx"}
	ActivationFailedGetCertHash       = CustomError{Code: 127, Message: activationFailedMessage, Details: "failed to get certificate hashes"}
	ActivationFailedProvCertNoMatch   = CustomError{Code: 128, Message: activationFailedMessage, Details: "the root of the provisioning certificate does not match any of the trusted roots in AMT"}
	ActivationFailedGeneralSettings   = CustomError{Code: 129, Message: activationFailedMessage, Details: "wsman message error, failed to get general settings"}
	ActivationFailedSetupService      = CustomError{Code: 130, Message: activationFailedMessage, Details: "wsman message error, failed to get host based setup service response"}
	ActivationFailedAddCert           = CustomError{Code: 131, Message: activationFailedMessage, Details: "wsman message error, failed to add certificate to AMT"}
	ActivationFailedGenerateNonce     = CustomError{Code: 132, Message: activationFailedMessage, Details: "failed to generate nonce"}
	ActivationFailedSignString        = CustomError{Code: 133, Message: activationFailedMessage, Details: "failed to create signed string"}
	ActivationFailedGetControlMode    = CustomError{Code: 134, Message: activationFailedMessage, Details: "failed to get control mode"}
	ActivationFailedControlMode       = CustomError{Code: 135, Message: activationFailedMessage, Details: "received invalid control mode"}
	DuplicateKey                      = CustomError{Code: 136, Message: "DuplicateKey", Details: "Key pair already exists"}
	WiredConfigurationFailed          = CustomError{Code: 137, Message: "WiredConfigurationFailed"}
	ActivationFailedCertHash          = CustomError{Code: 138, Message: activationFailedMessage, Details: "leaf certificate hash too long"}
	UnsupportedAMTVersion             = CustomError{Code: 138, Message: "UnsupportedAMTVersion"}
	LMSConnectionFailed               = CustomError{Code: 139, Message: "LMSConnectionFailed", Details: "Failed to connect to LMS. Please install LMS for activation."}
	ActivationFailedTEPOwnerNoMatch   = CustomError{Code: 140, Message: activationFailedMessage, Details: "no certificate in the provisioning certificate chain matches the TEP owner credential for AMT"}
	ActivationFailedTEPOwnerCAPolicy  = CustomError{Code: 141, Message: activationFailedMessage, Details: "the provisioning certificate CA that matches the TEP owner credential lacks the TEP owner CA policy 2.16.840.1.113741.1.2.5.10"}
)

// (150-199) Maintenance Errors
var (
	SyncClockFailed      = CustomError{Code: 150, Message: "SyncClockFailed"}
	SyncHostnameFailed   = CustomError{Code: 151, Message: "SyncHostnameFailed"}
	SyncIpFailed         = CustomError{Code: 152, Message: "SyncIpFailed"}
	ChangePasswordFailed = CustomError{Code: 153, Message: "ChangePasswordFailed"}
	SyncDeviceInfoFailed = CustomError{Code: 154, Message: "SyncDeviceInfoFailed"}
)

// (200-299) KPMU

// (300-399) Redfish

// (1000 - 3000) Amt PT Status Code Block
var AmtPtStatusCodeBase = CustomError{Code: 1000, Message: "AmtPtStatusCodeBase"}
