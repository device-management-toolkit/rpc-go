/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"context"
	cryptotls "crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/authorization"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/environmentdetection"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/ethernetport"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/general"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/managementpresence"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/publickey"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/publicprivate"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/redirection"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/remoteaccess"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/setupandconfiguration"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/timesynchronization"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/tls"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/userinitiatedconnection"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/wifiportconfiguration"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/concrete"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/credential"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/kvm"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/models"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/wifi"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/client"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/hostbasedsetup"
	ipshttp "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/http"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ieee8021x"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/optin"
	"github.com/device-management-toolkit/rpc-go/v2/internal/interfaces"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/sirupsen/logrus"
)

// WSMANer interface is now in the interfaces package
type WSMANer = interfaces.WSMANer

type GoWSMANMessages struct {
	wsmanMessages  wsman.Messages
	target         string
	localTransport *LocalTransport
}

func NewGoWSMANMessages(lmsAddress string) *GoWSMANMessages {
	return &GoWSMANMessages{
		target: lmsAddress,
	}
}

func (g *GoWSMANMessages) SetupWsmanClient(username, password string, useTLS, logAMTMessages bool, tlsConfig *cryptotls.Config) error {
	if useTLS && tlsConfig == nil {
		logrus.Warn("SetupWsmanClient called with useTLS=true and nil tlsConfig; using default tls.Config")

		tlsConfig = &cryptotls.Config{}
	}

	// Release any prior local transport's MEI handle; re-setup leaks handles otherwise.
	if g.localTransport != nil {
		if err := g.localTransport.Close(); err != nil {
			logrus.Debugf("closing previous local transport: %v", err)
		}

		g.localTransport = nil
	}

	clientParams := client.Parameters{
		Target:         g.target,
		Username:       username,
		Password:       password,
		UseDigest:      true,
		UseTLS:         useTLS,
		TlsConfig:      tlsConfig,
		LogAMTMessages: logAMTMessages,
	}

	probeTimeout := time.Duration(utils.LMSDialerTimeout) * time.Second

	if clientParams.UseTLS {
		clientParams.SelfSignedAllowed = tlsConfig.InsecureSkipVerify

		dialer := &cryptotls.Dialer{
			Config: tlsConfig,
		}

		conn, err := probeLMS(func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", utils.LMSAddress+":"+utils.LMSTLSPort)
		}, probeTimeout, utils.LMSRecoveryBudget, utils.LMSProbeRetryDelay)
		if err != nil {
			// A dial that was refused means LMS is genuinely down, so LME-over-HECI
			// is the correct path. But a dial that timed out or was accepted then
			// dropped means LMS is up with its TLS port stack restarting; it still
			// owns /dev/mei0, so falling back to HECI would only contend for the MEI
			// and fail with "device or resource busy". In that case probeLMS has
			// already exhausted the recovery budget, so surface the error instead.
			if errors.Is(err, errLMSUpButUnready) {
				logrus.Errorf("LMS is up but its TLS port did not recover within the retry budget; not falling back to HECI: %v", err)

				return err
			}

			// LMS answered but its certificate failed verification. LMS still owns
			// the MEI, so a HECI fallback would only fail with an unrelated handle
			// error and hide the real cause.
			if isCertVerificationError(err) {
				return fmt.Errorf("%w: %w", ErrAMTCertNotVerified, err)
			}

			logrus.Debugf("LMS TLS port not active, using LME-over-HECI with local TLS termination. LMS TLS dial error: %v", err)

			g.localTransport = NewLocalTransportTLS(tlsConfig)
			clientParams.Transport = g.localTransport
		} else {
			logrus.Debug("Successfully connected to LMS.")

			if tlsConn, ok := conn.(*cryptotls.Conn); ok {
				state := tlsConn.ConnectionState()
				if len(state.PeerCertificates) > 0 {
					cert := state.PeerCertificates[0]
					logrus.Trace("Server certificate: ", cert)
				} else {
					logrus.Warn("No peer certificates received from LMS TLS connection")
				}
			}

			defer conn.Close()
		}
	} else {
		dialer := &net.Dialer{}

		con, err := probeLMS(func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", utils.LMSAddress+":"+utils.LMSPort)
		}, probeTimeout, utils.LMSRecoveryBudget, utils.LMSProbeRetryDelay)
		if err != nil {
			// LMS up but its port did not recover: it still owns the MEI, so HECI
			// fallback is futile. Surface the error rather than contending for /dev/mei0.
			if errors.Is(err, errLMSUpButUnready) {
				logrus.Errorf("LMS is up but its local port did not recover within the retry budget; not falling back to HECI: %v", err)

				return err
			}

			logrus.Debug("LMS not active, using local transport instead.")

			g.localTransport = NewLocalTransport()
			clientParams.Transport = g.localTransport
		} else {
			logrus.Debug("Successfully connected to LMS.")
			con.Close()
		}
	}

	g.wsmanMessages = wsman.NewMessages(clientParams)

	return nil
}

// errLMSUpButUnready indicates the LMS dial reached LMS — it either timed out or
// was accepted then dropped mid-handshake — but LMS never became usable within
// the recovery budget. LMS owns /dev/mei0 while it is up, so the caller must NOT
// fall back to LME-over-HECI on this error: the MEI is unavailable and HECI
// would only fail with "device or resource busy".
var errLMSUpButUnready = errors.New("LMS is up but its local port is not ready")

// ErrAMTCertNotVerified indicates LMS presented an AMT TLS certificate that
// failed verification.
var ErrAMTCertNotVerified = errors.New("AMT TLS certificate could not be verified (use --skip-amt-cert-check to skip verification)")

// isCertVerificationError reports whether a TLS dial failed because the peer
// certificate was rejected, as opposed to LMS not answering.
func isCertVerificationError(err error) bool {
	var certErr *cryptotls.CertificateVerificationError

	return errors.As(err, &certErr)
}

// probeLMS dials LMS to decide whether an LMS daemon is answering or the caller
// must fall back to LME-over-HECI. The two failure classes are treated very
// differently:
//
//   - A dial that fails fast (connection refused / unreachable) means LMS is
//     genuinely down. It won't clear by waiting, so probeLMS returns the raw
//     error immediately and the caller falls back to HECI.
//   - A dial that times out, or is accepted then dropped mid-handshake (EOF /
//     reset), means LMS is up but its TLS port stack is momentarily restarting
//     (most notably right after activation). LMS still holds /dev/mei0, so a HECI
//     fallback would only contend for the MEI and fail with "device or resource
//     busy". probeLMS retries the dial until utils.LMSRecoveryBudget is spent and,
//     if LMS still hasn't recovered, wraps errLMSUpButUnready so the caller keeps
//     off HECI and surfaces a clean failure instead.
//
// Each attempt uses its own timeout-bound context.
func probeLMS(dial func(context.Context) (net.Conn, error), timeout, budget, retryDelay time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(budget)

	var lastErr error

	for attempt := 1; ; attempt++ {
		// Clamp the attempt to what is left of the budget: a full-length dial
		// started near the end would overrun the budget by up to one timeout.
		attemptTimeout := timeout
		if remaining := time.Until(deadline); remaining < attemptTimeout {
			attemptTimeout = remaining
		}

		ctx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		conn, err := dial(ctx)

		cancel()

		if err == nil {
			return conn, nil
		}

		// A dialer can hand back a usable-looking conn alongside an error (a
		// connect that completed but whose handshake failed). Nothing below reads
		// it, so close it or the retry loop leaks a descriptor per attempt.
		if conn != nil {
			if closeErr := conn.Close(); closeErr != nil {
				logrus.Debugf("closing LMS conn returned with dial error: %v", closeErr)
			}
		}

		lastErr = err

		// LMS genuinely down: fall back to HECI immediately (raw error, no sentinel).
		if !lmsUpButUnready(err) {
			return nil, err
		}

		// LMS answered the socket but isn't serving yet. Stop once another retry
		// would overrun the recovery budget, and tell the caller LMS is up so it
		// does not contend for the MEI via HECI.
		if time.Now().Add(retryDelay).After(deadline) {
			return nil, fmt.Errorf("%w: %w", errLMSUpButUnready, lastErr)
		}

		logrus.Debugf("LMS dial did not complete (attempt %d, %v); retrying while LMS local port restarts", attempt, err)
		time.Sleep(retryDelay)
	}
}

// lmsUpButUnready reports whether a failed LMS dial indicates LMS is up but not
// yet serving — a connect timeout, or a connection accepted then reset/closed
// mid-handshake (EOF) while the AMT/LMS TLS port stack restarts. A refused or
// otherwise fast-failing dial (LMS genuinely down) returns false.
//
// A timeout only implies "LMS restarting" when the dial targeted loopback,
// where LMS actually listens. If the dial timed out against a non-loopback
// address (e.g. "localhost" mis-resolving to a routable corporate IP), LMS was
// never really reached, so we return false and let the caller fall back to
// HECI instead of hard-failing after the recovery budget.
func lmsUpButUnready(err error) bool {
	if isDialTimeout(err) {
		return dialTargetIsLoopback(err)
	}

	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET)
}

// dialTargetIsLoopback reports whether a failed dial's target address is a
// loopback address. When the address cannot be determined from the error it
// returns true, preserving the historical "LMS is up, keep retrying" behavior
// for loopback dials rather than eagerly contending for the MEI over HECI.
func dialTargetIsLoopback(err error) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Addr == nil {
		return true
	}

	host, _, splitErr := net.SplitHostPort(opErr.Addr.String())
	if splitErr != nil {
		host = opErr.Addr.String()
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return true
	}

	return ip.IsLoopback()
}

// isDialTimeout reports whether err is a dial deadline/timeout rather than a
// fast failure such as connection refused.
func isDialTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}

// Close closes idle HTTP keep-alive connections and any open local transport connections
func (g *GoWSMANMessages) Close() error {
	if idle, ok := g.wsmanMessages.Client.(interface{ CloseIdleConnections() }); ok {
		idle.CloseIdleConnections()
	}

	if g.localTransport != nil {
		return g.localTransport.Close()
	}

	return nil
}

func (g *GoWSMANMessages) GetGeneralSettings() (general.Response, error) {
	return g.wsmanMessages.AMT.GeneralSettings.Get()
}

func (g *GoWSMANMessages) PutGeneralSettings(request general.GeneralSettingsRequest) (general.Response, error) {
	return g.wsmanMessages.AMT.GeneralSettings.Put(&request)
}

func (g *GoWSMANMessages) HostBasedSetupService(digestRealm, password string) (hostbasedsetup.Response, error) {
	return g.wsmanMessages.IPS.HostBasedSetupService.Setup(hostbasedsetup.AdminPassEncryptionTypeHTTPDigestMD5A1, digestRealm, password)
}

func (g *GoWSMANMessages) GetHostBasedSetupService() (hostbasedsetup.Response, error) {
	return g.wsmanMessages.IPS.HostBasedSetupService.Get()
}

func (g *GoWSMANMessages) AddNextCertInChain(cert string, isLeaf, isRoot bool) (hostbasedsetup.Response, error) {
	return g.wsmanMessages.IPS.HostBasedSetupService.AddNextCertInChain(cert, isLeaf, isRoot)
}

func (g *GoWSMANMessages) HostBasedSetupServiceAdmin(password, digestRealm string, nonce []byte, signature string, isUpgrade bool) (hostbasedsetup.Response, error) {
	if isUpgrade {
		return g.wsmanMessages.IPS.HostBasedSetupService.UpgradeClientToAdmin(base64.StdEncoding.EncodeToString(nonce), hostbasedsetup.SigningAlgorithmRSASHA2256, signature)
	}

	return g.wsmanMessages.IPS.HostBasedSetupService.AdminSetup(hostbasedsetup.AdminPassEncryptionTypeHTTPDigestMD5A1, digestRealm, password, base64.StdEncoding.EncodeToString(nonce), hostbasedsetup.SigningAlgorithmRSASHA2256, signature)
}

func (g *GoWSMANMessages) PartialUnprovision() (setupandconfiguration.Response, error) {
	return g.wsmanMessages.AMT.SetupAndConfigurationService.PartialUnprovision()
}

func (g *GoWSMANMessages) Unprovision(int) (setupandconfiguration.Response, error) {
	return g.wsmanMessages.AMT.SetupAndConfigurationService.Unprovision(1)
}

func (g *GoWSMANMessages) SetupMEBX(password string) (response setupandconfiguration.Response, err error) {
	return g.wsmanMessages.AMT.SetupAndConfigurationService.SetMEBXPassword(password)
}

func (g *GoWSMANMessages) GetSetupAndConfigurationService() (setupandconfiguration.Response, error) {
	return g.wsmanMessages.AMT.SetupAndConfigurationService.Get()
}

func (g *GoWSMANMessages) GetPublicKeyCerts() ([]publickey.RefinedPublicKeyCertificateResponse, error) {
	response, err := g.wsmanMessages.AMT.PublicKeyCertificate.Enumerate()
	if err != nil {
		return nil, err
	}

	response, err = g.wsmanMessages.AMT.PublicKeyCertificate.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return response.Body.RefinedPullResponse.PublicKeyCertificateItems, nil
}

func (g *GoWSMANMessages) GenerateKeyPair(keyAlgorithm publickey.KeyAlgorithm, keyLength publickey.KeyLength) (response publickey.Response, err error) {
	return g.wsmanMessages.AMT.PublicKeyManagementService.GenerateKeyPair(keyAlgorithm, keyLength)
}

func (g *GoWSMANMessages) UpdateAMTPassword(digestPassword string) (authorization.Response, error) {
	return g.wsmanMessages.AMT.AuthorizationService.SetAdminAclEntryEx(utils.AMTUserName, digestPassword)
}

func (g *GoWSMANMessages) CreateTLSCredentialContext(certHandle string) (response tls.Response, err error) {
	return g.wsmanMessages.AMT.TLSCredentialContext.Create(certHandle)
}

func (g *GoWSMANMessages) PutTLSCredentialContext(certHandle string) (response tls.Response, err error) {
	return g.wsmanMessages.AMT.TLSCredentialContext.Put(certHandle)
}

// GetPublicPrivateKeyPairs
// NOTE: RSA Key encoded as DES PKCS#1. The Exponent (E) is 65537 (0x010001).
// When this structure is used as an output parameter (GET or PULL method),
// only the public section of the key is exported.
func (g *GoWSMANMessages) GetPublicPrivateKeyPairs() ([]publicprivate.RefinedPublicPrivateKeyPair, error) {
	response, err := g.wsmanMessages.AMT.PublicPrivateKeyPair.Enumerate()
	if err != nil {
		return nil, err
	}

	response, err = g.wsmanMessages.AMT.PublicPrivateKeyPair.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return response.Body.RefinedPullResponse.PublicPrivateKeyPairItems, nil
}

func (g *GoWSMANMessages) GetWiFiSettings() ([]wifi.WiFiEndpointSettingsResponse, error) {
	response, err := g.wsmanMessages.CIM.WiFiEndpointSettings.Enumerate()
	if err != nil {
		return nil, err
	}

	response, err = g.wsmanMessages.CIM.WiFiEndpointSettings.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return response.Body.PullResponse.EndpointSettingsItems, nil
}

func (g *GoWSMANMessages) GetEthernetSettings() ([]ethernetport.SettingsResponse, error) {
	response, err := g.wsmanMessages.AMT.EthernetPortSettings.Enumerate()
	if err != nil {
		return nil, err
	}

	response, err = g.wsmanMessages.AMT.EthernetPortSettings.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return response.Body.PullResponse.EthernetPortItems, nil
}

func (g *GoWSMANMessages) PutEthernetSettings(ethernetPortSettings ethernetport.SettingsRequest, instanceId string) (ethernetport.Response, error) {
	return g.wsmanMessages.AMT.EthernetPortSettings.Put(instanceId, ethernetPortSettings)
}

// ErrIPv6NotSupported reports that AMT exposes no IPv6 settings for the wired
// interface (no CIM_ElementSettingData associates the wired CIM_EthernetPort
// with an IPS_IPv6PortSettings instance).
var ErrIPv6NotSupported = errors.New("IPv6 is not supported on the wired AMT interface")

// errTooManyPullPages reports a CIM_ElementSettingData enumeration that never
// reached EndOfSequence within maxElementSettingDataPages pulls.
var errTooManyPullPages = errors.New("CIM_ElementSettingData enumeration did not end")

const (
	// maxElementSettingDataPages bounds the Pull loop. AMT pages this class
	// (33 items came back as 17 + 16), so a few pages are normal.
	maxElementSettingDataPages = 50
	wiredEthernetPortDeviceID  = "Intel(r) AMT Ethernet Port 0"
	cimEthernetPortClass       = "CIM_EthernetPort"
)

// GetWiredIPv6Association returns the CIM_ElementSettingData that ties the
// wired CIM_EthernetPort to its IPS_IPv6PortSettings. Its IsCurrent field is
// the wired IPv6 enable state. It returns ErrIPv6NotSupported when no such
// association exists.
func (g *GoWSMANMessages) GetWiredIPv6Association() (elementsettingdata.ElementSettingData, error) {
	response, err := g.wsmanMessages.CIM.ElementSettingData.Enumerate()
	if err != nil {
		return elementsettingdata.ElementSettingData{}, err
	}

	enumerationContext := response.Body.EnumerateResponse.EnumerationContext

	var items []elementsettingdata.ElementSettingData

	for page := 0; ; page++ {
		if page == maxElementSettingDataPages {
			return elementsettingdata.ElementSettingData{}, fmt.Errorf("%w after %d pages", errTooManyPullPages, maxElementSettingDataPages)
		}

		response, err = g.wsmanMessages.CIM.ElementSettingData.Pull(enumerationContext)
		if err != nil {
			return elementsettingdata.ElementSettingData{}, err
		}

		pull := response.Body.PullResponse
		items = append(items, pull.Items...)

		if pull.EndOfSequence.Local != "" {
			break
		}

		if pull.EnumerationContext != "" {
			enumerationContext = pull.EnumerationContext
		}
	}

	for _, item := range items {
		if isWiredIPv6Association(item) {
			return item, nil
		}
	}

	return elementsettingdata.ElementSettingData{}, ErrIPv6NotSupported
}

func isWiredIPv6Association(item elementsettingdata.ElementSettingData) bool {
	managed := item.ManagedElement.ReferenceParameters
	if !strings.HasSuffix(managed.ResourceURI, cimEthernetPortClass) ||
		!strings.HasSuffix(item.SettingData.ReferenceParameters.ResourceURI, ipv6portsettings.IPSIPv6PortSettings) {
		return false
	}

	for _, selector := range managed.SelectorSet.Selectors {
		if selector.Name == "DeviceID" && selector.Text == wiredEthernetPortDeviceID {
			return true
		}
	}

	return false
}

// SetWiredIPv6Association enables or disables wired IPv6 by Putting the
// association back with IsCurrent set to Current or NotCurrent.
func (g *GoWSMANMessages) SetWiredIPv6Association(item elementsettingdata.ElementSettingData, enabled bool) error {
	item.IsCurrent = elementsettingdata.IsCurrentNotCurrent
	if enabled {
		item.IsCurrent = elementsettingdata.IsCurrentCurrent
	}

	_, err := g.wsmanMessages.CIM.ElementSettingData.Put(item)

	return err
}

// GetWiredIPv6Settings returns the IPS_IPv6PortSettings of the wired interface.
func (g *GoWSMANMessages) GetWiredIPv6Settings() (ipv6portsettings.IPv6PortSettings, error) {
	response, err := g.wsmanMessages.IPS.IPv6PortSettings.GetByInstanceID(ipv6portsettings.WiredInstanceID)
	if err != nil {
		return ipv6portsettings.IPv6PortSettings{}, err
	}

	return response.Body.GetResponse, nil
}

func (g *GoWSMANMessages) DeletePublicPrivateKeyPair(instanceId string) error {
	_, err := g.wsmanMessages.AMT.PublicPrivateKeyPair.Delete(instanceId)

	return err
}

func (g *GoWSMANMessages) DeletePublicCert(instanceId string) error {
	_, err := g.wsmanMessages.AMT.PublicKeyCertificate.Delete(instanceId)

	return err
}

func (g *GoWSMANMessages) GetCredentialRelationships() (credential.Items, error) {
	response, err := g.wsmanMessages.CIM.CredentialContext.Enumerate()
	if err != nil {
		return credential.Items{}, err
	}

	response, err = g.wsmanMessages.CIM.CredentialContext.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return credential.Items{}, err
	}

	return response.Body.PullResponse.Items, nil
}

func (g *GoWSMANMessages) GetConcreteDependencies() ([]concrete.ConcreteDependency, error) {
	response, err := g.wsmanMessages.CIM.ConcreteDependency.Enumerate()
	if err != nil {
		return nil, err
	}

	response, err = g.wsmanMessages.CIM.ConcreteDependency.Pull(response.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return response.Body.PullResponse.Items, nil
}

func (g *GoWSMANMessages) DeleteWiFiSetting(instanceID string) error {
	_, err := g.wsmanMessages.CIM.WiFiEndpointSettings.Delete(instanceID)

	return err
}

func (g *GoWSMANMessages) AddTrustedRootCert(caCert string) (handle string, err error) {
	response, err := g.wsmanMessages.AMT.PublicKeyManagementService.AddTrustedRootCertificate(caCert)
	if err != nil {
		return "", err
	}

	if len(response.Body.AddTrustedRootCertificate_OUTPUT.CreatedCertificate.ReferenceParameters.SelectorSet.Selectors) > 0 {
		handle = response.Body.AddTrustedRootCertificate_OUTPUT.CreatedCertificate.ReferenceParameters.SelectorSet.Selectors[0].Text
	}

	return handle, nil
}

func (g *GoWSMANMessages) AddClientCert(clientCert string) (handle string, err error) {
	response, err := g.wsmanMessages.AMT.PublicKeyManagementService.AddCertificate(clientCert)
	if err != nil {
		return "", err
	}

	if len(response.Body.AddCertificate_OUTPUT.CreatedCertificate.ReferenceParameters.SelectorSet.Selectors) > 0 {
		handle = response.Body.AddCertificate_OUTPUT.CreatedCertificate.ReferenceParameters.SelectorSet.Selectors[0].Text
	}

	return handle, nil
}

func (g *GoWSMANMessages) AddPrivateKey(privateKey string) (handle string, err error) {
	response, err := g.wsmanMessages.AMT.PublicKeyManagementService.AddKey(privateKey)
	if err != nil && response.Body.AddKey_OUTPUT.ReturnValue == 2058 {
		return "", utils.DuplicateKey
	} else if err != nil {
		return "", err
	}

	if len(response.Body.AddKey_OUTPUT.CreatedKey.ReferenceParameters.SelectorSet.Selectors) > 0 {
		handle = response.Body.AddKey_OUTPUT.CreatedKey.ReferenceParameters.SelectorSet.Selectors[0].Text
	}

	return handle, nil
}

func (g *GoWSMANMessages) DeleteKeyPair(instanceID string) error {
	_, err := g.wsmanMessages.AMT.PublicKeyManagementService.Delete(instanceID)

	return err
}

func (g *GoWSMANMessages) EnableWiFi(enableSync, uefiWiFiSync bool) error {
	response, err := g.wsmanMessages.AMT.WiFiPortConfigurationService.Get()
	if err != nil {
		return err
	}

	bootCapabilities, err := g.wsmanMessages.AMT.BootCapabilities.Get()
	if err != nil {
		return err
	}

	uefiWiFiSyncState := false
	if bootCapabilities.Body.BootCapabilitiesGetResponse.UEFIWiFiCoExistenceAndProfileShare && uefiWiFiSync {
		uefiWiFiSyncState = uefiWiFiSync
	}

	// Determine the sync state based on input parameter
	syncState := wifiportconfiguration.LocalSyncDisabled
	if enableSync {
		syncState = wifiportconfiguration.UnrestrictedSync
	}

	// Apply configuration when either local sync state or UEFI profile share differs
	if response.Body.WiFiPortConfigurationService.LocalProfileSynchronizationEnabled != syncState ||
		response.Body.WiFiPortConfigurationService.UEFIWiFiProfileShareEnabled != uefiWiFiSyncState {
		putRequest := wifiportconfiguration.WiFiPortConfigurationServiceRequest{
			RequestedState:                     response.Body.WiFiPortConfigurationService.RequestedState,
			EnabledState:                       response.Body.WiFiPortConfigurationService.EnabledState,
			HealthState:                        response.Body.WiFiPortConfigurationService.HealthState,
			ElementName:                        response.Body.WiFiPortConfigurationService.ElementName,
			SystemCreationClassName:            response.Body.WiFiPortConfigurationService.SystemCreationClassName,
			SystemName:                         response.Body.WiFiPortConfigurationService.SystemName,
			CreationClassName:                  response.Body.WiFiPortConfigurationService.CreationClassName,
			Name:                               response.Body.WiFiPortConfigurationService.Name,
			LocalProfileSynchronizationEnabled: syncState,
			LastConnectedSsidUnderMeControl:    response.Body.WiFiPortConfigurationService.LastConnectedSsidUnderMeControl,
			NoHostCsmeSoftwarePolicy:           response.Body.WiFiPortConfigurationService.NoHostCsmeSoftwarePolicy,
			UEFIWiFiProfileShareEnabled:        uefiWiFiSyncState,
		}

		_, err := g.wsmanMessages.AMT.WiFiPortConfigurationService.Put(putRequest)
		if err != nil {
			return err
		}
	}

	// always turn wifi on via state change request
	// Enumeration 32769 - WiFi is enabled in S0 + Sx/AC
	_, err = g.wsmanMessages.CIM.WiFiPort.RequestStateChange(32769)
	if err != nil {
		return err // utils.WSMANMessageError
	}

	return nil
}

func (g *GoWSMANMessages) AddWiFiSettings(wifiEndpointSettings wifi.WiFiEndpointSettingsRequest, ieee8021xSettings models.IEEE8021xSettings, wifiEndpoint, clientCredential, caCredential string) (response wifiportconfiguration.Response, err error) {
	return g.wsmanMessages.AMT.WiFiPortConfigurationService.AddWiFiSettings(wifiEndpointSettings, ieee8021xSettings, wifiEndpoint, clientCredential, caCredential)
}

func (g *GoWSMANMessages) PUTTLSSettings(instanceID string, tlsSettingData tls.SettingDataRequest) (response tls.Response, err error) {
	return g.wsmanMessages.AMT.TLSSettingData.Put(instanceID, tlsSettingData)
}

func (g *GoWSMANMessages) GetLowAccuracyTimeSynch() (response timesynchronization.Response, err error) {
	return g.wsmanMessages.AMT.TimeSynchronizationService.GetLowAccuracyTimeSynch()
}

func (g *GoWSMANMessages) SetHighAccuracyTimeSynch(ta0, tm1, tm2 int64) (response timesynchronization.Response, err error) {
	return g.wsmanMessages.AMT.TimeSynchronizationService.SetHighAccuracyTimeSynch(ta0, tm1, tm2)
}

func (g *GoWSMANMessages) EnumerateTLSSettingData() (response tls.Response, err error) {
	return g.wsmanMessages.AMT.TLSSettingData.Enumerate()
}

func (g *GoWSMANMessages) PullTLSSettingData(enumerationContext string) (response tls.Response, err error) {
	return g.wsmanMessages.AMT.TLSSettingData.Pull(enumerationContext)
}

func (g *GoWSMANMessages) CommitChanges() (response setupandconfiguration.Response, err error) {
	return g.wsmanMessages.AMT.SetupAndConfigurationService.CommitChanges()
}

func (g *GoWSMANMessages) GeneratePKCS10RequestEx(keyPair, nullSignedCertificateRequest string, signingAlgorithm publickey.SigningAlgorithm) (response publickey.Response, err error) {
	return g.wsmanMessages.AMT.PublicKeyManagementService.GeneratePKCS10RequestEx(keyPair, nullSignedCertificateRequest, signingAlgorithm)
}

func (g *GoWSMANMessages) GetIPSIEEE8021xSettings() (response ieee8021x.Response, err error) {
	return g.wsmanMessages.IPS.IEEE8021xSettings.Get()
}

func (g *GoWSMANMessages) PutIPSIEEE8021xSettings(ieee8021xSettings ieee8021x.IEEE8021xSettingsRequest) (response ieee8021x.Response, err error) {
	return g.wsmanMessages.IPS.IEEE8021xSettings.Put(ieee8021xSettings)
}

func (g *GoWSMANMessages) SetIPSIEEE8021xCertificates(serverCertificateIssuer, clientCertificate string) (response ieee8021x.Response, err error) {
	return g.wsmanMessages.IPS.IEEE8021xSettings.SetCertificates(serverCertificateIssuer, clientCertificate)
}

func (g *GoWSMANMessages) RequestRedirectionStateChange(requestedState redirection.RequestedState) (response redirection.Response, err error) {
	return g.wsmanMessages.AMT.RedirectionService.RequestStateChange(requestedState)
}

func (g *GoWSMANMessages) RequestKVMStateChange(requestedState kvm.KVMRedirectionSAPRequestStateChangeInput) (response kvm.Response, err error) {
	return g.wsmanMessages.CIM.KVMRedirectionSAP.RequestStateChange(requestedState)
}

func (g *GoWSMANMessages) GetKVMRedirectionSAP() (response kvm.Response, err error) {
	return g.wsmanMessages.CIM.KVMRedirectionSAP.Get()
}

func (g *GoWSMANMessages) PutRedirectionState(requestedState *redirection.RedirectionRequest) (response redirection.Response, err error) {
	return g.wsmanMessages.AMT.RedirectionService.Put(requestedState)
}

func (g *GoWSMANMessages) GetRedirectionService() (response redirection.Response, err error) {
	return g.wsmanMessages.AMT.RedirectionService.Get()
}

func (g *GoWSMANMessages) GetIpsOptInService() (response optin.Response, err error) {
	return g.wsmanMessages.IPS.OptInService.Get()
}

func (g *GoWSMANMessages) PutIpsOptInService(request optin.OptInServiceRequest) (response optin.Response, err error) {
	return g.wsmanMessages.IPS.OptInService.Put(request)
}

func (g *GoWSMANMessages) GetMPSSAP() (response []managementpresence.ManagementRemoteResponse, err error) {
	enumResult, err := g.wsmanMessages.AMT.ManagementPresenceRemoteSAP.Enumerate()
	if err != nil {
		return nil, err
	}

	pullResult, err := g.wsmanMessages.AMT.ManagementPresenceRemoteSAP.Pull(enumResult.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return pullResult.Body.PullResponse.ManagementRemoteItems, nil
}

func (g *GoWSMANMessages) AddMPS(password, server string, port int) (response remoteaccess.AddMpServerResponse, err error) {
	mpsServer := remoteaccess.AddMpServerRequest{
		AccessInfo: server,
		InfoFormat: remoteaccess.IPv4Address,
		Port:       port,
		AuthMethod: remoteaccess.UsernamePasswordAuthentication,
		Username:   "admin",
		Password:   password,
	}

	if mpsServer.InfoFormat == 3 {
		mpsServer.CommonName = server
	}

	result, err := g.wsmanMessages.AMT.RemoteAccessService.AddMPS(mpsServer)
	if err != nil {
		return result.Body.AddMpServerResponse, err
	}

	return result.Body.AddMpServerResponse, nil
}

func (g *GoWSMANMessages) AddRemoteAccessPolicyRule(remoteAccessTrigger remoteaccess.Trigger, selectorValue string) (response remoteaccess.AddRemoteAccessPolicyRuleResponse, err error) {
	policyRule := remoteaccess.RemoteAccessPolicyRuleRequest{
		Trigger:        remoteAccessTrigger,
		TunnelLifeTime: 0,
		ExtendedData:   "AAAAAAAAABk=", // Equals to 25 seconds in base 64 with network order
	}

	if remoteAccessTrigger == remoteaccess.UserInitiated {
		policyRule.TunnelLifeTime = 300
		policyRule.ExtendedData = ""
	}

	result, err := g.wsmanMessages.AMT.RemoteAccessService.AddRemoteAccessPolicyRule(policyRule, selectorValue)
	if err != nil {
		return result.Body.AddRemotePolicyRuleResponse, err
	}

	return result.Body.AddRemotePolicyRuleResponse, nil
}

func (g *GoWSMANMessages) PutRemoteAccessPolicyAppliesToMPS(policy remoteaccess.RemoteAccessPolicyAppliesToMPSResponse) (response remoteaccess.Body, err error) {
	remoteAccessPolicyAppliesToMPS := &remoteaccess.RemoteAccessPolicyAppliesToMPSRequest{
		ManagedElement: remoteaccess.ManagedElement{
			B:       "http://schemas.xmlsoap.org/ws/2004/08/addressing",
			Address: policy.ManagedElement.Address,
			ReferenceParameters: remoteaccess.ReferenceParameters{
				C:           "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
				ResourceURI: policy.ManagedElement.ReferenceParameters.ResourceURI,
			},
		},
		MPSType:       remoteaccess.BothMPS,
		OrderOfAccess: 0,
		PolicySet: remoteaccess.PolicySet{
			Address: policy.PolicySet.Address,
			B:       "http://schemas.xmlsoap.org/ws/2004/08/addressing",
			ReferenceParameters: remoteaccess.ReferenceParameters{
				C:           "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
				ResourceURI: policy.PolicySet.ReferenceParameters.ResourceURI,
			},
		},
	}
	// iterate over the policy set and add the selectors
	for _, policySet := range policy.PolicySet.ReferenceParameters.SelectorSet.Selectors {
		remoteAccessPolicyAppliesToMPS.PolicySet.ReferenceParameters.SelectorSet.Selectors = append(remoteAccessPolicyAppliesToMPS.PolicySet.ReferenceParameters.SelectorSet.Selectors, remoteaccess.Selector{
			Name: policySet.Name,
			Text: policySet.Text,
		})
	}

	result, err := g.wsmanMessages.AMT.RemoteAccessPolicyAppliesToMPS.Put(remoteAccessPolicyAppliesToMPS)
	if err != nil {
		return result.Body, err
	}

	return result.Body, nil
}

func (g *GoWSMANMessages) RemoveMPSSAP(name string) (err error) {
	_, err = g.wsmanMessages.AMT.ManagementPresenceRemoteSAP.Delete(name)
	if err != nil {
		return err
	}

	return nil
}

func (g *GoWSMANMessages) GetRemoteAccessPolicies() (response []remoteaccess.RemoteAccessPolicyAppliesToMPSResponse, err error) {
	enumResult, err := g.wsmanMessages.AMT.RemoteAccessPolicyAppliesToMPS.Enumerate()
	if err != nil {
		return nil, err
	}

	pullResult, err := g.wsmanMessages.AMT.RemoteAccessPolicyAppliesToMPS.Pull(enumResult.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return pullResult.Body.PullResponse.PolicyAppliesItems, nil
}

func (g *GoWSMANMessages) RemoveRemoteAccessPolicyRules() error {
	_, err := g.wsmanMessages.AMT.RemoteAccessPolicyRule.Delete("User Initiated")
	if err != nil && !strings.Contains(err.Error(), "DestinationUnreachable") {
		return err
	}

	_, err = g.wsmanMessages.AMT.RemoteAccessPolicyRule.Delete("Alert")
	if err != nil && !strings.Contains(err.Error(), "DestinationUnreachable") {
		return err
	}

	_, err = g.wsmanMessages.AMT.RemoteAccessPolicyRule.Delete("Periodic")
	if err != nil && !strings.Contains(err.Error(), "DestinationUnreachable") {
		return err
	}

	return nil
}

func (g *GoWSMANMessages) RequestStateChangeCIRA() (response userinitiatedconnection.RequestStateChange_OUTPUT, err error) {
	result, err := g.wsmanMessages.AMT.UserInitiatedConnectionService.RequestStateChange(userinitiatedconnection.BIOSandOSInterfacesEnabled)
	if err != nil {
		return response, err
	}

	return result.Body.RequestStateChange_OUTPUT, nil
}

func (g *GoWSMANMessages) GetEnvironmentDetectionSettings() (response environmentdetection.EnvironmentDetectionSettingDataResponse, err error) {
	result, err := g.wsmanMessages.AMT.EnvironmentDetectionSettingData.Get()
	if err != nil {
		return response, err
	}

	return result.Body.GetAndPutResponse, nil
}

func (g *GoWSMANMessages) PutEnvironmentDetectionSettings(request environmentdetection.EnvironmentDetectionSettingDataRequest) (response environmentdetection.EnvironmentDetectionSettingDataResponse, err error) {
	result, err := g.wsmanMessages.AMT.EnvironmentDetectionSettingData.Put(request)
	if err != nil {
		return response, err
	}

	return result.Body.GetAndPutResponse, nil
}

// GetHTTPProxy retrieves the HTTP Proxy settings via enumerate/pull
func (g *GoWSMANMessages) GetHTTPProxy() (response ipshttp.Response, err error) {
	enumResult, err := g.wsmanMessages.IPS.HTTPProxyService.Enumerate()
	if err != nil {
		return response, err
	}

	pullResult, err := g.wsmanMessages.IPS.HTTPProxyService.Pull(enumResult.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return response, err
	}

	return pullResult, nil
}

// GetHTTPProxyAccessPoints retrieves all configured proxy access points
func (g *GoWSMANMessages) GetHTTPProxyAccessPoints() (response []ipshttp.HTTPProxyAccessPointItem, err error) {
	enumResult, err := g.wsmanMessages.IPS.HTTPProxyAccessPointService.Enumerate()
	if err != nil {
		return nil, err
	}

	pullResult, err := g.wsmanMessages.IPS.HTTPProxyAccessPointService.Pull(enumResult.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		return nil, err
	}

	return pullResult.Body.PullResponse.Items, nil
}

// DeleteHTTPProxyAccessPoint deletes an IPS HTTP Proxy Access Point by name
func (g *GoWSMANMessages) DeleteHTTPProxyAccessPoint(name string) (response ipshttp.ProxyAccessPointResponse, err error) {
	return g.wsmanMessages.IPS.HTTPProxyAccessPointService.Delete(name)
}

// AddHTTPProxyAccessPoint adds an IPS HTTP Proxy Access Point via IPS_HTTPProxyService
func (g *GoWSMANMessages) AddHTTPProxyAccessPoint(accessInfo string, infoFormat, port int, networkDnsSuffix string) (response ipshttp.Response, err error) {
	// Convert infoFormat int to the library enum
	var fmtEnum ipshttp.InfoFormat

	switch infoFormat {
	case int(ipshttp.InfoFormatIPv4):
		fmtEnum = ipshttp.InfoFormatIPv4
	case int(ipshttp.InfoFormatIPv6):
		fmtEnum = ipshttp.InfoFormatIPv6
	default:
		fmtEnum = ipshttp.InfoFormatFQDN
	}

	return g.wsmanMessages.IPS.HTTPProxyService.AddProxyAccessPoint(accessInfo, fmtEnum, port, networkDnsSuffix)
}
