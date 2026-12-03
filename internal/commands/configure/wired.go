/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package configure

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/ethernetport"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ieee8021x"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	"github.com/device-management-toolkit/rpc-go/v2/internal/certs"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands"
	localamt "github.com/device-management-toolkit/rpc-go/v2/internal/local/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	log "github.com/sirupsen/logrus"
)

// WiredCmd represents ethernet configuration
type WiredCmd struct {
	ConfigureBaseCmd

	// 802.1x settings
	IEEE8021xProfileName            string `help:"802.1x profile name" name:"ieee8021xProfileName"`
	IEEE8021xUsername               string `help:"802.1x username" alias:"username" name:"ieee8021xUsername"`
	IEEE8021xPassword               string `help:"802.1x password" env:"IEEE8021X_PASSWORD" name:"ieee8021xPassword"`
	IEEE8021xAuthenticationProtocol int    `help:"802.1x authentication protocol (0=EAP-TLS, 2=PEAPv0/EAP-MSCHAPv2)" alias:"authenticationprotocol" enum:"0,2" default:"0" name:"ieee8021xAuthenticationProtocol"`
	IEEE8021xPrivateKey             string `help:"802.1x private key (PEM format)" env:"IEEE8021X_PRIVATE_KEY" alias:"privatekey" name:"ieee8021xPrivateKey"`
	IEEE8021xClientCert             string `help:"802.1x client certificate (PEM format)" env:"IEEE8021X_CLIENT_CERT" alias:"clientcert" name:"ieee8021xClientCert"`
	IEEE8021xCACert                 string `help:"802.1x CA certificate (PEM format)" env:"IEEE8021X_CA_CERT" alias:"cacert" name:"ieee8021xCACert"`

	// Enterprise Assistant settings
	EAAddress  string `help:"Enterprise Assistant address" name:"eaAddress"`
	EAUsername string `help:"Enterprise Assistant username" name:"eaUsername"`
	EAPassword string `help:"Enterprise Assistant password" env:"EA_PASSWORD" name:"eaPassword"`

	// Ethernet settings
	DHCPEnabled   *bool  `help:"Enable DHCP" name:"dhcp"`
	IPSyncEnabled bool   `help:"Enable IP Sync with host OS" name:"ipsync"`
	IPAddress     string `help:"Static IP address" name:"ipaddress"`
	SubnetMask    string `help:"Subnet mask" name:"subnetmask"`
	Gateway       string `help:"Default gateway" name:"gateway"`
	PrimaryDNS    string `help:"Primary DNS server" name:"primarydns"`
	SecondaryDNS  string `help:"Secondary DNS server" name:"secondarydns"`

	// IPv6 settings
	IPv6Enabled *bool `help:"Enable or disable AMT IPv6 on the wired port (AMT picks its own addresses)" name:"ipv6"`
	// IPv6UnsupportedWarnOnly turns "IPv6 not supported" on enable into a
	// warning. Set by library callers; not a CLI flag.
	IPv6UnsupportedWarnOnly bool `kong:"-"`
}

// ipv6AddressWait bounds how long configureIPv6 waits for AMT to report a
// link-local address after enabling IPv6; ipv6AddressPoll is the interval
// between reads. Package vars so tests can shorten them.
var (
	ipv6AddressWait = 10 * time.Second
	ipv6AddressPoll = time.Second
)

var errIPv6Unsupported = errors.New("this device's AMT does not support IPv6 on the wired port")

// AfterApply prints security warnings if sensitive values were passed via CLI flags.
func (cmd *WiredCmd) AfterApply(amtCommand amt.Interface) error {
	if err := cmd.AMTBaseCmd.AfterApply(amtCommand); err != nil {
		return err
	}

	commands.WarnIfCredentialsOnCLI(
		commands.CredentialCLI{Value: cmd.EAPassword, FlagName: []string{"eaPassword"}},
		commands.CredentialCLI{Value: cmd.IEEE8021xPassword, FlagName: []string{"ieee8021xPassword"}},
		commands.CredentialCLI{Value: cmd.IEEE8021xPrivateKey, FlagName: []string{"ieee8021xPrivateKey", "privatekey"}},
		commands.CredentialCLI{Value: cmd.IEEE8021xClientCert, FlagName: []string{"ieee8021xClientCert", "clientcert"}},
		commands.CredentialCLI{Value: cmd.IEEE8021xCACert, FlagName: []string{"ieee8021xCACert", "cacert"}},
	)

	return nil
}

// Validate implements Kong's Validate interface for MEBx command validation
func (cmd *WiredCmd) Validate() error {
	// First call the base Validate to handle password validation
	if err := cmd.ConfigureBaseCmd.Validate(); err != nil {
		return err
	}

	if err := validateIEEE8021xAuthenticationProtocol(cmd.IEEE8021xAuthenticationProtocol); err != nil {
		return err
	}

	// Validate DHCP vs static IP configuration
	dhcpEnabled := cmd.DHCPEnabled != nil && *cmd.DHCPEnabled
	staticIPProvided := cmd.staticIPProvided()

	// Require explicit choice between DHCP or static configuration, unless
	// this is an IPv6-only request (--ipsync, 802.1x and EA still need an
	// IPv4 choice).
	if !dhcpEnabled && !staticIPProvided {
		if cmd.IPv6Enabled != nil && !cmd.IPSyncEnabled {
			if !cmd.ieee8021xOrEAProvided() {
				return nil
			}

			// Kong fills these from IEEE8021X_*/EA_* environment variables
			// too, so say where they may have come from.
			return fmt.Errorf("802.1x/Enterprise Assistant settings (including IEEE8021X_*/EA_* environment variables) require -dhcp or static IP settings")
		}

		return fmt.Errorf("must specify -dhcp or static IP settings (ipaddress, subnetmask, gateway, primarydns)")
	}

	if dhcpEnabled && staticIPProvided {
		return fmt.Errorf("cannot specify static IP settings when DHCP is enabled")
	}

	if !dhcpEnabled && staticIPProvided {
		// Validate static IP settings are complete
		if cmd.IPAddress == "" {
			return fmt.Errorf("IP address is required for static configuration")
		}

		if cmd.SubnetMask == "" {
			return fmt.Errorf("subnet mask is required for static configuration")
		}

		if cmd.Gateway == "" {
			return fmt.Errorf("gateway is required for static configuration")
		}

		if cmd.PrimaryDNS == "" {
			return fmt.Errorf("primary DNS is required for static configuration")
		}

		// Validate IP address formats
		if net.ParseIP(cmd.IPAddress) == nil {
			return fmt.Errorf("invalid IP address format: %s", cmd.IPAddress)
		}

		if net.ParseIP(cmd.SubnetMask) == nil {
			return fmt.Errorf("invalid subnet mask format: %s", cmd.SubnetMask)
		}

		if net.ParseIP(cmd.Gateway) == nil {
			return fmt.Errorf("invalid gateway format: %s", cmd.Gateway)
		}

		if net.ParseIP(cmd.PrimaryDNS) == nil {
			return fmt.Errorf("invalid primary DNS format: %s", cmd.PrimaryDNS)
		}

		if cmd.SecondaryDNS != "" && net.ParseIP(cmd.SecondaryDNS) == nil {
			return fmt.Errorf("invalid secondary DNS format: %s", cmd.SecondaryDNS)
		}
	}

	return nil
}

// Run executes the wired configuration command
func (cmd *WiredCmd) Run(ctx *commands.Context) error {
	// Ensure runtime initialization (password + WSMAN client)
	if err := cmd.EnsureRuntime(ctx); err != nil {
		return err
	}

	log.Info("Configuring wired ethernet settings...")

	ipv4Requested := cmd.ipv4Requested()
	if ipv4Requested {
		wiredPortFound, err := cmd.configureIPv4()
		if err != nil {
			if cmd.IPv6Enabled != nil {
				return fmt.Errorf("%w (IPv6 not changed)", err)
			}

			return err
		}

		// No wired port: IPv4 was not applied, so report the IPv6 outcome
		// (unsupported on enable) unwrapped.
		if !wiredPortFound {
			if cmd.IPv6Enabled == nil {
				return nil
			}

			return cmd.configureIPv6()
		}
	}

	if cmd.IPv6Enabled == nil {
		return nil
	}

	if err := cmd.configureIPv6(); err != nil {
		if ipv4Requested {
			return fmt.Errorf("wired IPv4 settings were applied, but IPv6 configuration failed: %w", err)
		}

		return err
	}

	return nil
}

// ipv4Requested reports whether --dhcp or a static IP option was given.
func (cmd *WiredCmd) ipv4Requested() bool {
	return (cmd.DHCPEnabled != nil && *cmd.DHCPEnabled) || cmd.staticIPProvided()
}

// staticIPProvided reports whether any static IPv4 option was given.
func (cmd *WiredCmd) staticIPProvided() bool {
	return cmd.IPAddress != "" || cmd.SubnetMask != "" || cmd.Gateway != "" || cmd.PrimaryDNS != "" || cmd.SecondaryDNS != ""
}

// ieee8021xOrEAProvided reports whether any 802.1x or Enterprise Assistant
// option was given.
func (cmd *WiredCmd) ieee8021xOrEAProvided() bool {
	return cmd.IEEE8021xProfileName != "" || cmd.IEEE8021xUsername != "" || cmd.IEEE8021xPassword != "" ||
		cmd.IEEE8021xAuthenticationProtocol != 0 || cmd.IEEE8021xPrivateKey != "" || cmd.IEEE8021xClientCert != "" ||
		cmd.IEEE8021xCACert != "" || cmd.EAAddress != "" || cmd.EAUsername != "" || cmd.EAPassword != ""
}

// configureIPv4 applies the DHCP/static settings and 802.1x to the wired port.
// It reports false, with no error, when the device has no wired port.
func (cmd *WiredCmd) configureIPv4() (bool, error) {
	// Get the current ethernet settings
	getResponse, err := cmd.WSMan.GetEthernetSettings()
	if err != nil {
		return false, fmt.Errorf("failed to get current ethernet settings: %w", err)
	}

	if len(getResponse) == 0 {
		return false, fmt.Errorf("no ethernet settings found")
	}

	// Pick the wired port by identity, not position: a LAN-less device
	// enumerates only its wireless port, and writing wired settings to it
	// fails with e:UnsupportedFeature.
	wiredPort, found := findWiredPort(getResponse)
	if !found {
		log.Warn("Device does not have a wired network adapter; skipping wired network configuration")

		return false, nil
	}

	// Create the request for the new settings based on current settings
	settingsRequest := cmd.createEthernetSettingsRequest(wiredPort)

	// Update the ethernet settings in AMT
	_, err = cmd.WSMan.PutEthernetSettings(settingsRequest, settingsRequest.InstanceID)
	if err != nil {
		return false, fmt.Errorf("failed to configure ethernet settings: %w", err)
	}

	// For now, disable any existing 802.1x profile (simple implementation)
	err = cmd.disable8021xProfile()
	if err != nil {
		log.Warnf("Failed to disable 802.1x profile: %v", err)
		// Don't fail the entire operation for this
	}

	// Check to configure 802.1x - only if profile name is provided
	if cmd.IEEE8021xProfileName == "" {
		log.Info("Wired settings configured successfully")

		return true, nil
	}

	// Configure 802.1x
	err = cmd.configure8021x()
	if err != nil {
		return false, fmt.Errorf("failed to configure 802.1x: %w", err)
	}

	// TODO: Implement Enterprise Assistant configuration if EA settings are provided
	if cmd.EAAddress != "" {
		log.Warn("Enterprise Assistant configuration not yet implemented in this command")
	}

	log.Info("Wired settings configured with 802.1x successfully")

	return true, nil
}

// findWiredPort returns the first AMT_EthernetPortSettings entry that is not
// the wireless NIC.
func findWiredPort(ports []ethernetport.SettingsResponse) (ethernetport.SettingsResponse, bool) {
	for _, port := range ports {
		if !isWirelessPort(port) {
			return port, true
		}
	}

	return ethernetport.SettingsResponse{}, false
}

// createEthernetSettingsRequest creates an ethernet settings request based on current settings and command parameters
func (cmd *WiredCmd) createEthernetSettingsRequest(getResponse ethernetport.SettingsResponse) ethernetport.SettingsRequest {
	settingsRequest := ethernetport.SettingsRequest{
		XMLName:        getResponse.XMLName,
		H:              "",
		ElementName:    getResponse.ElementName,
		InstanceID:     getResponse.InstanceID,
		SharedMAC:      getResponse.SharedMAC,
		SharedStaticIp: getResponse.SharedStaticIp,
		IpSyncEnabled:  getResponse.IpSyncEnabled,
		DHCPEnabled:    getResponse.DHCPEnabled,
		IPAddress:      getResponse.IPAddress,
		SubnetMask:     getResponse.SubnetMask,
		DefaultGateway: getResponse.DefaultGateway,
		PrimaryDNS:     getResponse.PrimaryDNS,
		SecondaryDNS:   getResponse.SecondaryDNS,
	}

	// Determine configuration mode
	dhcpEnabled := cmd.DHCPEnabled != nil && *cmd.DHCPEnabled
	staticIPProvided := cmd.IPAddress != "" || cmd.SubnetMask != "" || cmd.Gateway != "" || cmd.PrimaryDNS != "" || cmd.SecondaryDNS != ""
	/**
	 * CONFIGURATION | DHCPEnabled | IpSyncEnabled | SharedStaticIp | IPAddress | SubnetMask | DefaultGwy | PrimaryDNS | SecondaryDNS
	 * ------------------------------------------------------------------------------------------------------------------------------------------------
	 *     DHCP      | TRUE        | TRUE          | FALSE          | NULL      | NULL       | NULL       | NULL       | NULL
	 * ------------------------------------------------------------------------------------------------------------------------------------------------
	 *   Static IP   | FALSE       | FALSE         | FALSE          | Required  | Required   | Optional   | Optional   | Optional
	 *   Static IP   | FALSE       | TRUE          | TRUE           | NULL      | NULL       | NULL       | NULL       | NULL
	 * ------------------------------------------------------------------------------------------------------------------------------------------------
	 */
	if dhcpEnabled {
		// DHCP mode
		settingsRequest.DHCPEnabled = true
		settingsRequest.IpSyncEnabled = true
		settingsRequest.SharedStaticIp = false
	} else if staticIPProvided {
		// Static IP mode
		settingsRequest.DHCPEnabled = false
		settingsRequest.IpSyncEnabled = cmd.IPSyncEnabled
		// SharedStaticIp follows IpSyncEnabled
		settingsRequest.SharedStaticIp = settingsRequest.IpSyncEnabled

		// Set static IP settings
		settingsRequest.IPAddress = cmd.IPAddress
		settingsRequest.SubnetMask = cmd.SubnetMask
		settingsRequest.DefaultGateway = cmd.Gateway
		settingsRequest.PrimaryDNS = cmd.PrimaryDNS
		settingsRequest.SecondaryDNS = cmd.SecondaryDNS
	}

	if settingsRequest.IpSyncEnabled || settingsRequest.DHCPEnabled {
		settingsRequest.IPAddress = ""
		settingsRequest.SubnetMask = ""
		settingsRequest.DefaultGateway = ""
		settingsRequest.PrimaryDNS = ""
		settingsRequest.SecondaryDNS = ""
	}

	return settingsRequest
}

// disable8021xProfile disables any existing 802.1x profile
func (cmd *WiredCmd) disable8021xProfile() error {
	response, err := cmd.WSMan.GetIPSIEEE8021xSettings()
	if err != nil {
		return err
	}

	// Enabled(2), Disabled(3), Enabled without certificates(6)
	if response.Body.IEEE8021xSettingsResponse.Enabled != 3 {
		request := ieee8021x.IEEE8021xSettingsRequest{
			ElementName: response.Body.IEEE8021xSettingsResponse.ElementName,
			InstanceID:  response.Body.IEEE8021xSettingsResponse.InstanceID,
			Enabled:     3,
		}

		_, err = cmd.WSMan.PutIPSIEEE8021xSettings(request)
		if err != nil {
			return err
		}

		// Delete unused certificates
		certs.PruneCerts(cmd.WSMan)
	}

	return nil
}

// configure8021x configures IEEE 802.1x settings for wired ethernet
func (cmd *WiredCmd) configure8021x() error {
	log.Infof("Configuring 802.1x profile: %s", cmd.IEEE8021xProfileName)

	// TODO: Add Enterprise Assistant support similar to old code
	if cmd.EAAddress != "" {
		log.Warn("Enterprise Assistant configuration not yet implemented for IEEE 802.1x")
		// For now, fall back to manual certificate configuration
	}

	// Use common certificate configuration function
	handles, err := certs.ConfigureIEEE8021xCertificates(cmd.WSMan, cmd.IEEE8021xPrivateKey, cmd.IEEE8021xClientCert, cmd.IEEE8021xCACert)
	if err != nil {
		return fmt.Errorf("failed to configure certificates: %w", err)
	}

	// Get current IEEE 802.1x settings
	getIEEESettings, err := cmd.WSMan.GetIPSIEEE8021xSettings()
	if err != nil {
		return fmt.Errorf("failed to get current IEEE 802.1x settings: %w", err)
	}

	// Configure IEEE 802.1x settings using current settings as base
	request := ieee8021x.IEEE8021xSettingsRequest{
		ElementName:                     getIEEESettings.Body.IEEE8021xSettingsResponse.ElementName,
		InstanceID:                      getIEEESettings.Body.IEEE8021xSettingsResponse.InstanceID,
		Username:                        cmd.IEEE8021xUsername,
		AuthenticationProtocol:          cmd.IEEE8021xAuthenticationProtocol,
		AvailableInS0:                   true,
		Enabled:                         2, // Enabled
		PxeTimeout:                      120,
		RoamingIdentity:                 "",
		ServerCertificateName:           "",
		ServerCertificateNameComparison: 0,
	}

	// Only set password for PEAP-MSCHAPv2 (AuthenticationProtocol == 2)
	if request.AuthenticationProtocol == 2 {
		request.Password = cmd.IEEE8021xPassword
	}

	_, err = cmd.WSMan.PutIPSIEEE8021xSettings(request)
	if err != nil {
		return fmt.Errorf("failed to configure IEEE 802.1x settings: %w", err)
	}

	log.Info("IEEE8021x settings updated successfully")

	// Set certificates only for EAP-TLS (AuthenticationProtocol == 0)
	if cmd.IEEE8021xAuthenticationProtocol == 0 && (handles.RootCertHandle != "" || handles.ClientCertHandle != "") {
		_, err = cmd.WSMan.SetIPSIEEE8021xCertificates(handles.RootCertHandle, handles.ClientCertHandle)
		if err != nil {
			return fmt.Errorf("failed to set IEEE 802.1x certificates: %w", err)
		}
	}

	log.Infof("Successfully configured 802.1x profile: %s", cmd.IEEE8021xProfileName)

	return nil
}

// configureIPv6 enables or disables AMT IPv6 on the wired port. After enabling
// it waits for AMT to report a link-local address and logs the addresses.
func (cmd *WiredCmd) configureIPv6() error {
	enable := *cmd.IPv6Enabled

	association, err := cmd.WSMan.GetWiredIPv6Association()
	if errors.Is(err, localamt.ErrIPv6NotSupported) {
		if !enable {
			return nil
		}

		if cmd.IPv6UnsupportedWarnOnly {
			log.Warn(errIPv6Unsupported.Error())

			return nil
		}

		return errIPv6Unsupported
	}

	if err != nil {
		return fmt.Errorf("failed to read AMT wired IPv6 state: %w", err)
	}

	// IsCurrent Unknown matches neither state, so it is always Put.
	if enable && association.IsCurrent == elementsettingdata.IsCurrentCurrent {
		log.Info("AMT wired IPv6 is already enabled")

		settings, err := cmd.WSMan.GetWiredIPv6Settings()
		if err != nil {
			warnIPv6AddressRead(err)

			return nil
		}

		logIPv6Addresses(ipv6portsettings.ParseAddressInfo(settings.CurrentAddressInfo))

		return nil
	}

	if !enable && association.IsCurrent == elementsettingdata.IsCurrentNotCurrent {
		log.Info("AMT wired IPv6 is already disabled")

		return nil
	}

	if err := cmd.WSMan.SetWiredIPv6Association(association, enable); err != nil {
		return fmt.Errorf("failed to update AMT wired IPv6 state: %w", err)
	}

	if !enable {
		log.Info("AMT wired IPv6 disabled")

		return nil
	}

	cmd.waitForIPv6Addresses()

	return nil
}

// waitForIPv6Addresses polls the wired IPv6 settings until a link-local
// address appears or ipv6AddressWait passes, then logs what AMT holds. The
// addresses are informational: IPv6 is already enabled, so a failed read only
// warns.
func (cmd *WiredCmd) waitForIPv6Addresses() {
	deadline := time.Now().Add(ipv6AddressWait)

	for {
		settings, err := cmd.WSMan.GetWiredIPv6Settings()
		if err != nil {
			warnIPv6AddressRead(err)

			return
		}

		addresses := ipv6portsettings.ParseAddressInfo(settings.CurrentAddressInfo)
		if hasLinkLocalAddress(addresses) {
			logIPv6Addresses(addresses)

			return
		}

		if !time.Now().Before(deadline) {
			log.Warn("AMT IPv6 is enabled; addresses have not appeared yet")

			return
		}

		time.Sleep(ipv6AddressPoll)
	}
}

func warnIPv6AddressRead(err error) {
	log.Warnf("Could not read AMT wired IPv6 addresses: %v", err)
}

func hasLinkLocalAddress(addresses []ipv6portsettings.AddressInfo) bool {
	for _, address := range addresses {
		if address.Type == ipv6portsettings.AddressTypeLinkLocal {
			return true
		}
	}

	return false
}

func logIPv6Addresses(addresses []ipv6portsettings.AddressInfo) {
	for _, address := range addresses {
		log.Infof("%s (%s, %s)", address.Address, address.Type, address.State)
	}
}
