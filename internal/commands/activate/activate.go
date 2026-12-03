/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package activate

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/config"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/security"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands/drive"
	"github.com/device-management-toolkit/rpc-go/v2/internal/device"
	"github.com/device-management-toolkit/rpc-go/v2/internal/orchestrator"
	"github.com/device-management-toolkit/rpc-go/v2/internal/profile"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// ActivateCmd represents the activate command with automatic mode detection
// Uses -u/--url for remote activation and -l/--local for explicit local activation
type ActivateCmd struct {
	commands.AMTBaseCmd

	// Mode selection flags
	Local bool   `help:"Force local activation mode" short:"l" name:"local"`
	URL   string `help:"RPS server URL (enables remote activation)" short:"u" name:"url"`

	// Remote activation flags
	Profile string `help:"Profile name to use for legacy remote activation (wss/ws). For local/HTTP profiles, pass a file path instead." name:"profile"`
	Proxy   string `help:"Proxy server URL for RPS connection (legacy remote)" name:"proxy"`

	// HTTP profile fetch auth flags are provided via embedded ServerAuthFlags (includes auth-endpoint)

	// Optional decryption key for local or HTTP-delivered encrypted profile content
	Key string `help:"32 byte key to decrypt profile (local file or raw HTTP body)" short:"k" name:"key" env:"CONFIG_ENCRYPTION_KEY"`

	// Common flags (used by both local and remote)
	DNS          string `help:"DNS suffix override" short:"d" name:"dns"`
	Hostname     string `help:"Hostname override" name:"hostname"`
	FriendlyName string `help:"Friendly name to associate with this device" name:"name"`
	UUID         string `help:"UUID override (prevents MPS connection)" name:"uuid"`

	// Local activation flags
	CCM bool `help:"Activate in Client Control Mode" name:"ccm"`
	ACM bool `help:"Activate in Admin Control Mode" name:"acm"`

	// Local configuration flags that can be loaded from YAML
	ProvisioningCert    string `help:"Provisioning certificate (base64 encoded)" env:"PROVISIONING_CERT" name:"provisioningCert"`
	ProvisioningCertPwd string `help:"Provisioning certificate password" env:"PROVISIONING_CERT_PASSWORD" name:"provisioningCertPwd"`
	MEBxPassword        string `help:"MEBx password for AMT19+ TLS activation" env:"MEBX_PASSWORD" name:"mebxpassword"`
	TLSTunnel           bool   `help:"Enable end-to-end TLS tunneling through RPS (enabled by default)" name:"tls-tunnel" default:"true"`
	SkipIPRenew         bool   `help:"Skip DHCP renewal of IP address if AMT becomes enabled" name:"skipIPRenew"`
	StopConfig          bool   `help:"Transition AMT from in-provisioning to pre-provisioning state" name:"stopConfig"`
}

// AfterApply prints CLI credential warnings and runs the embedded AMT setup hook.
func (cmd *ActivateCmd) AfterApply(amtCommand amt.Interface) error {
	if err := cmd.AMTBaseCmd.AfterApply(amtCommand); err != nil {
		return err
	}

	commands.WarnIfCredentialsOnCLI(
		commands.CredentialCLI{Value: cmd.ProvisioningCert, FlagName: []string{"provisioningCert"}},
		commands.CredentialCLI{Value: cmd.ProvisioningCertPwd, FlagName: []string{"provisioningCertPwd"}},
		commands.CredentialCLI{Value: cmd.MEBxPassword, FlagName: []string{"mebxpassword"}},
		commands.CredentialCLI{Value: cmd.Key, FlagName: []string{"key", "k"}},
	)

	return nil
}

// RequiresAMTPassword indicates whether this command requires AMT password
// For activate, password is required for local activation (to set the AMT password).
// The stopConfig path does not require an AMT password.
func (cmd *ActivateCmd) RequiresAMTPassword() bool {
	return !cmd.StopConfig
}

// Validate checks the command configuration and determines activation mode
func (cmd *ActivateCmd) Validate() error {
	log.Trace("Entering Validate method of ActivateCmd")

	// Determine if caller intends local activation (explicit --local or local-only flags)
	localIntent := cmd.Local || cmd.hasLocalActivationFlags()

	// Resolve local-vs-remote precedence when both are present.
	// - For HTTP(S) URL: keep the URL (used to fetch a profile and orchestrate steps) and ignore local flags.
	// - For WS/WSS URL: mixing with --local is invalid and should fail early to preserve legacy semantics.
	if localIntent && cmd.URL != "" {
		lowerURL := strings.ToLower(cmd.URL)
		if strings.HasPrefix(lowerURL, "http://") || strings.HasPrefix(lowerURL, "https://") {
			log.Warn("Both --url and local activation flags detected; proceeding with local activation via http://")
			// Clear URL so we don't trigger HTTP profile fullflow during local runs (prevents recursion)
			cmd.URL = ""
		}
	}

	// If URL is specified, split behavior by scheme
	if cmd.URL != "" {
		if strings.HasPrefix(strings.ToLower(cmd.URL), "ws://") || strings.HasPrefix(strings.ToLower(cmd.URL), "wss://") {
			// --local must not be combined with ws/wss remote URLs
			if cmd.Local {
				return fmt.Errorf("cannot specify both --local and --url flags")
			}
			// Legacy remote activation via RPS requires profile name
			if cmd.Profile == "" {
				return fmt.Errorf("--profile is required for remote activation with ws/wss URLs")
			}

			// Disallow local/HTTP-only flags with legacy messages for tests
			if cmd.CCM {
				return fmt.Errorf("--ccm flag is only valid for local activation, not with --url")
			}

			if cmd.ACM {
				return fmt.Errorf("--acm flag is only valid for local activation, not with --url")
			}

			if cmd.StopConfig {
				return fmt.Errorf("--stopConfig flag is only valid for local activation, not with --url")
			}

			if cmd.ProvisioningCert != "" {
				return fmt.Errorf("--provisioningCert flag is only valid for local activation, not with --url")
			}

			if cmd.ProvisioningCertPwd != "" {
				return fmt.Errorf("--provisioningCertPwd flag is only valid for local activation, not with --url")
			}

			if cmd.SkipIPRenew {
				return fmt.Errorf("--skipIPRenew flag is only valid for local activation, not with --url")
			}

			// if cmd.AuthToken != "" || cmd.AuthUsername != "" || cmd.AuthPassword != "" || cmd.Key != "" {
			// 	return fmt.Errorf("HTTP auth/decryption flags are not valid with ws/wss --url")
			// }

			// Warn about UUID override
			if cmd.UUID != "" {
				log.Warn("Overriding UUID prevents device from connecting to MPS")
			}

			return nil
		}

		if strings.HasPrefix(strings.ToLower(cmd.URL), "http://") || strings.HasPrefix(strings.ToLower(cmd.URL), "https://") {
			// HTTP profile fetch fullflow. Disallow local-only flags
			if cmd.CCM || cmd.ACM {
				return fmt.Errorf("local activation flags are not valid with HTTP(S) --url")
			}
			// Do not require --profile for HTTP(S)
			return nil
		}

		return fmt.Errorf("unsupported url scheme: %s", cmd.URL)
	}

	// If --profile is provided, handle file vs. name
	if cmd.Profile != "" {
		// In local intent, ignore a non-file profile name to avoid forcing ws/wss URL
		if localIntent && !looksLikeFilePath(cmd.Profile) {
			log.Warn("Ignoring --profile as a name for local activation; provide a file path to run a local profile fullflow")

			cmd.Profile = ""
		}

		if looksLikeFilePath(cmd.Profile) {
			// Disallow local activation flags that conflict; orchestrator uses profile
			if cmd.CCM || cmd.ACM || cmd.StopConfig {
				return fmt.Errorf("--ccm/--acm/--stopConfig are not valid when --profile points to a file")
			}

			if cmd.URL != "" {
				return fmt.Errorf("cannot combine file --profile with --url")
			}

			return nil
		}

		// Otherwise treat as legacy profile name; require ws/wss URL (only when not in local intent)
		if !localIntent && cmd.URL == "" {
			return fmt.Errorf("--profile as a name requires --url with ws/wss scheme")
		}
	}

	// If --local is specified or local flags are present, it's local mode
	if localIntent {
		// For local activation, validate mode selection unless stopConfig is used
		if !cmd.StopConfig && !cmd.CCM && !cmd.ACM {
			return fmt.Errorf("local activation requires either --ccm, --acm, or --stopConfig")
		}

		// CCM and ACM are mutually exclusive
		if cmd.CCM && cmd.ACM {
			return fmt.Errorf("cannot specify both --ccm and --acm")
		}

		return nil
	}

	// If no mode indicators are present, show help
	return fmt.Errorf("specify either --url for remote activation or --local/--ccm/--acm for local activation")
}

// hasLocalActivationFlags checks if any local-specific flags are set
func (cmd *ActivateCmd) hasLocalActivationFlags() bool {
	return cmd.CCM || cmd.ACM || cmd.StopConfig ||
		cmd.ProvisioningCert != "" || cmd.ProvisioningCertPwd != "" || cmd.SkipIPRenew
}

// Run executes the activate command based on detected mode
func (cmd *ActivateCmd) Run(ctx *commands.Context) error {
	log.Tracef("Entering Run method of ActivateCmd. Context: %s", ctx.AuthEndpoint)

	// Local activation paths require AMT password unless stopConfig.
	// When a profile file is provided, skip the password prompt — the profile
	// contains the AdminPassword and runLocalProfileFullflow will resolve it.
	isProfileFile := cmd.Profile != "" && looksLikeFilePath(cmd.Profile)

	if (cmd.Local || cmd.hasLocalActivationFlags()) && cmd.RequiresAMTPassword() {
		// Profile flows run every AMT operation in orchestrator steps that each
		// open their own handle, so this command must not open an LME/MEI handle
		// here — a handle held across ExecuteProfile blocks each step with EBUSY
		// ("mei connect busy" → "device or resource busy"). Only the direct
		// --ccm/--acm path (runLocalActivation) needs this WSMAN client.
		//
		// This guard covers the profile-*file* path only. The HTTP profile path
		// never reaches it (it requires cmd.Local || hasLocalActivationFlags()),
		// and it deliberately opens WSMAN of its own below to read live TLS state
		// off an already-activated device, releasing the handle again before
		// orchestration starts.
		if !isProfileFile {
			if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
				return err
			}

			if err := cmd.EnsureWSMAN(ctx); err != nil {
				return err
			}
		}
	}
	// Determine activation mode based on flags
	if cmd.URL != "" {
		// Remote URL provided: choose path by scheme
		lower := strings.ToLower(cmd.URL)
		if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
			// Legacy remote activation path. If device already activated (control mode != 0),
			// a password is required downstream for authenticated operations; prompt now if missing.
			if cmd.ControlMode != 0 && strings.TrimSpace(ctx.AMTPassword) == "" {
				if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
					return err
				}
				// WSMAN not required for remote activation, so we do not call EnsureWSMAN here.
			}

			log.Debugf("Running legacy remote activation with URL: %s", cmd.URL)

			return cmd.runRemoteActivation(ctx)
		}

		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			log.Debugf("Running HTTP(S) profile fullflow from URL: %s", cmd.URL)

			return cmd.runHttpProfileFullflow(ctx)
		}

		return fmt.Errorf("unsupported url scheme: %s", cmd.URL)
	}

	// If profile looks like a file path, run local file fullflow
	if cmd.Profile != "" && looksLikeFilePath(cmd.Profile) {
		log.Debugf("Running local profile fullflow from file: %s", cmd.Profile)

		return cmd.runLocalProfileFullflow(ctx)
	}

	// Local activation mode (either explicit --local or local flags present)
	log.Debug("Running local activation")

	return cmd.runLocalActivation(ctx)
}

// runRemoteActivation executes remote activation using the remote service
func (cmd *ActivateCmd) runRemoteActivation(ctx *commands.Context) error {
	// Create remote activation command with current flags
	remoteCmd := RemoteActivateCmd{
		URL:              cmd.URL,
		Profile:          cmd.Profile,
		DNS:              cmd.DNS,
		Hostname:         cmd.Hostname,
		UUID:             cmd.UUID,
		FriendlyName:     cmd.FriendlyName,
		Proxy:            cmd.Proxy,
		TLSTunnel:        cmd.TLSTunnel,
		LocalTLSEnforced: cmd.LocalTLSEnforced,
		ServerAuthFlags:  ctx.ServerAuthFlags,
	}

	// Validate and execute the remote command
	if err := remoteCmd.Validate(); err != nil {
		return err
	}

	return remoteCmd.Run(ctx)
}

// runHttpProfileFullflow fetches a profile over HTTP(S) and runs the orchestrator
func (cmd *ActivateCmd) runHttpProfileFullflow(ctx *commands.Context) error {
	// Reuse ProfileFetcher
	fetcher := &profile.ProfileFetcher{
		URL:           cmd.URL,
		Token:         ctx.AuthToken,
		TenantID:      ctx.TenantID,
		Username:      ctx.AuthUsername,
		Password:      ctx.AuthPassword,
		AuthEndpoint:  ctx.AuthEndpoint,
		SkipCertCheck: ctx.SkipCertCheck,
	}

	// Allow client-provided key for HTTP bodies or envelopes missing key
	if cmd.Key != "" {
		fetcher.ClientKey = cmd.Key
	}

	// Authenticate once using the fetcher's own auth logic, then reuse the token
	token, err := fetcher.GetToken()
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	if token != "" {
		fetcher.Token = token
	}

	cfg, err := fetcher.FetchProfile()
	if err != nil {
		return err
	}

	// Resolve AMT/MEBx/MPS passwords — generate random ones when the profile requests it.
	amtPassword, mebxPassword, mpsPassword, err := profile.ResolvePasswords(&cfg)
	if err != nil {
		return fmt.Errorf("failed to resolve passwords: %w", err)
	}

	// Resolve console base URL and device GUID for device registration and potential cleanup.
	consoleBaseURL, guid, err := cmd.resolveConsoleInfo(ctx, fetcher)
	if err != nil {
		return fmt.Errorf("failed to resolve console info: %w", err)
	}

	hasCIRA := profileHasCIRA(&cfg)

	if consoleBaseURL != "" {
		// Already-activated device with TLS not decided by the profile: read its live TLS state, then release before orchestration.
		if cmd.ControlMode != AMTControlModePreProvisioning && !cmd.tlsResolvedFromProfile(&cfg) {
			// Prompt for the AMT password (if not supplied) so we can read TLS over WSMAN; ctx.AMTPassword is reused by the orchestrator.
			if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
				log.Warnf("Could not obtain AMT password for TLS read; device TLS settings will default to off: %v", err)
			}

			if err := cmd.EnsureWSMAN(ctx); err != nil {
				log.Warnf("WSMAN setup failed; device TLS settings will default to off: %v", err)
			}
		}

		addErr := cmd.addDeviceToConsole(ctx, consoleBaseURL, token, guid, amtPassword, mebxPassword, mpsPassword, hasCIRA, profileConnectionType(hasCIRA), &cfg)

		if cmd.WSMan != nil {
			cmd.WSMan.Close()
			cmd.WSMan = nil
		}

		if addErr != nil {
			return fmt.Errorf("failed to add device to console: %w", addErr)
		}
	}

	// Pass through the current AMT password (if provided) so orchestrator can
	// rotate to the profile's AdminPassword without prompting.
	// Also store in ctx so postActivationSync can use it for WSMAN TLS probing.
	if strings.TrimSpace(ctx.AMTPassword) == "" && amtPassword != "" {
		ctx.AMTPassword = amtPassword
	}

	// Release any LME/MEI handle this command holds before orchestration; the
	// in-process steps each open their own handle and would otherwise fail with
	// EBUSY ("mei connect busy" → "device or resource busy"). Whether the held
	// handle actually blocks a step depends on the OS and the LMS build, so this
	// close reproduces as a failure only on some combinations — do not remove it
	// as dead code because a given machine survives without it.
	if cmd.WSMan != nil {
		cmd.WSMan.Close()
		cmd.WSMan = nil
	}

	orch := orchestrator.NewProfileOrchestrator(cfg, ctx.AMTPassword, cmd.MEBxPassword, ctx.SkipAMTCertCheck)
	orch.SetActivator(cmd.localActivator)

	// Sync deviceInfo after activation completes (success or failure)
	defer cmd.postActivationSync(ctx, consoleBaseURL, token, guid)

	if err := orch.ExecuteProfile(); err != nil {
		// When CIRA configuration fails, clear the MPS password from the console
		if errors.Is(err, orchestrator.ErrCIRAConfiguration) && mpsPassword != "" {
			cmd.clearMPSPasswordFromConsole(ctx, consoleBaseURL, token, guid)
		}

		return err
	}

	log.Info("Profile fullflow completed successfully")

	return nil
}

// extracts the console base URL from the fetcher and determines the device GUID.
func (cmd *ActivateCmd) resolveConsoleInfo(ctx *commands.Context, fetcher *profile.ProfileFetcher) (string, string, error) {
	parsed, err := url.Parse(fetcher.URL)
	if err != nil {
		return "", "", fmt.Errorf("invalid URL: %w", err)
	}

	consoleBaseURL := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

	guid := cmd.UUID
	if guid == "" && ctx.AMTCommand != nil {
		guid, err = ctx.AMTCommand.GetUUID()
		if err != nil {
			return "", "", fmt.Errorf("failed to get device UUID: %w", err)
		}
	}

	return consoleBaseURL, guid, nil
}

// removes the MPS password from the device record in the console.
func (cmd *ActivateCmd) clearMPSPasswordFromConsole(ctx *commands.Context, consoleBaseURL, token, guid string) {
	if guid == "" {
		log.Warn("Cannot clear MPS password: device GUID is unknown")

		return
	}

	if err := device.ClearDeviceMPSPassword(consoleBaseURL, token, ctx.TenantID, guid, ctx.SkipCertCheck, ctx.DevicesEndpoint); err != nil {
		log.Warnf("failed to clear MPS password: %v", err)
	} else {
		log.Info("MPS password cleared after CIRA failure")
	}
}

// profileHasCIRA reports whether the profile will configure CIRA. It uses the
// same rule as the orchestrator's CIRA step, which needs the MPS address and
// the MPS certificate; with only one of them the step is skipped.
func profileHasCIRA(cfg *config.Configuration) bool {
	cira := cfg.Configuration.AMTSpecific.CIRA

	return cira.MPSAddress != "" && cira.MPSCert != ""
}

// profileConnectionType is the Console connectionType a profile asks for.
func profileConnectionType(hasCIRA bool) string {
	if hasCIRA {
		return device.ConnectionTypeCIRA
	}

	return device.ConnectionTypeDirect
}

// addDeviceToConsole registers or updates the device in the console before activation.
// connectionType is sent only when the device is created; it is empty when the
// caller does not know it. An existing record keeps its value here, and the
// sync after activation reports what AMT actually has configured.
func (cmd *ActivateCmd) addDeviceToConsole(ctx *commands.Context, consoleBaseURL, token, guid, amtPassword, mebxPassword, mpsPassword string, hasCIRA bool, connectionType string, cfg *config.Configuration) error {
	// Console requires hostname to be an IP address for connectivity
	hostname := cmd.Hostname
	if hostname == "" {
		hostname = getLocalIP()
	}

	// FriendlyName is the human-readable device name (OS hostname)
	friendlyName := cmd.FriendlyName
	if friendlyName == "" {
		friendlyName, _ = os.Hostname()
		if friendlyName == "" {
			friendlyName = hostname
		}
	}

	useTLS, allowSelfSigned := cmd.resolveTLSFlags(cfg)

	isLMSAvailable := utils.DetectLMS(cmd.LocalTLSEnforced)

	osInfo := utils.GetOSInfo()

	var lmsVersion string
	if isLMSAvailable {
		lmsVersion = utils.GetLMSVersion()
	}

	discovered := false
	isElevated := utils.IsElevated()
	heciAvailable := cmd.HECIAvailable

	payload := device.DevicePayload{
		GUID:            guid,
		Hostname:        hostname,
		FriendlyName:    friendlyName,
		Tags:            cfg.Tags,
		Username:        utils.AMTUserName,
		Password:        amtPassword,
		MEBXPassword:    mebxPassword,
		UseTLS:          useTLS,
		AllowSelfSigned: allowSelfSigned,
		DeviceInfo: &device.DeviceInfo{
			Discovered:           &discovered,
			IsElevated:           &isElevated,
			HECIAvailable:        &heciAvailable,
			LMSInstalled:         &isLMSAvailable,
			LMSVersion:           lmsVersion,
			OSName:               osInfo.Name,
			OSVersion:            osInfo.Version,
			OSDistro:             osInfo.Distro,
			CPUModel:             utils.GetCPUModel(),
			OSIPAddress:          utils.GetOSIPAddress(),
			EthernetAdapterCount: utils.GetEthernetAdapterCount(),
			MonitorConnected:     utils.DetectMonitorConnected(),
		},
	}

	if hasCIRA {
		payload.MPSUsername = utils.AMTUserName
		payload.MPSPassword = mpsPassword
	} else {
		payload.MPSUsername = ""
		payload.MPSPassword = ""
	}

	payload.ConnectionType = connectionType

	err := device.AddDevice(consoleBaseURL, token, ctx.TenantID, payload, ctx.SkipCertCheck, ctx.DevicesEndpoint)
	if err == nil {
		return nil
	}

	// Only fall back to PATCH when the device already exists (HTTP 409 Conflict).
	var statusErr *device.StatusError
	if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusConflict {
		log.Debugf("Device already exists in console, updating device credentials")

		// Clear discovered field for PATCH updates (only sent during POST)
		payload.DeviceInfo.Discovered = nil
		// The record already has a connectionType. The activation has not run
		// yet, so do not replace it with what the profile intends.
		payload.ConnectionType = ""

		if updateErr := device.UpdateDevice(consoleBaseURL, token, ctx.TenantID, payload, ctx.SkipCertCheck, ctx.DevicesEndpoint); updateErr != nil {
			return fmt.Errorf("update also failed: %v", updateErr)
		}

		return nil
	}

	return err
}

// tlsResolvedFromProfile reports whether TLS flags are already decided by the profile (or local enforcement), so AMT need not be queried.
func (cmd *ActivateCmd) tlsResolvedFromProfile(cfg *config.Configuration) bool {
	return cfg.Configuration.TLS.Enabled || cmd.LocalTLSEnforced
}

// resolveTLSFlags determines UseTLS and AllowSelfSigned for the device payload.
// 1. If the profile has TLS enabled → both true.
// 2. Otherwise query the device's current Remote TLS settings via WSMAN:
//   - Remote TLS enabled → both true.
//   - All other cases → both false.
func (cmd *ActivateCmd) resolveTLSFlags(cfg *config.Configuration) (useTLS, allowSelfSigned bool) {
	if cmd.tlsResolvedFromProfile(cfg) {
		return true, true
	}

	if cmd.WSMan == nil {
		log.Debug("WSMAN not available, skipping TLS settings check")

		return false, false
	}

	enumerateRsp, err := cmd.WSMan.EnumerateTLSSettingData()
	if err != nil {
		log.Warnf("Failed to enumerate TLS settings: %v", err)

		return false, false
	}

	pullRsp, err := cmd.WSMan.PullTLSSettingData(enumerateRsp.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		log.Warnf("Failed to pull TLS settings: %v", err)

		return false, false
	}

	// AMT firmware emits the Remote TLS InstanceID with either the ASCII trademark
	// "Intel(r) AMT 802.3 TLS Settings" or the Unicode "Intel® AMT 802.3 TLS Settings"
	// depending on version, so match on the stable suffix instead of an exact literal.
	for _, item := range pullRsp.Body.PullResponse.SettingDataItems {
		if strings.HasSuffix(item.InstanceID, "AMT 802.3 TLS Settings") && item.Enabled {
			return true, true
		}
	}

	return false, false
}

// getLocalIP returns the first non-loopback IPv4 address, falling back to os.Hostname().
func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.IsLoopback() {
				continue
			}

			if ip4 := ipNet.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}

	h, err := os.Hostname()
	if err == nil && h != "" {
		return h
	}

	return "unknown"
}

// runLocalProfileFullflow loads a local profile file (optionally decrypt) and runs the orchestrator
func (cmd *ActivateCmd) runLocalProfileFullflow(ctx *commands.Context) error {
	// Load the profile first so its TLS settings are available for device registration.
	var cfg config.Configuration

	if cmd.Key == "" {
		c, err := profile.LoadProfile(cmd.Profile)
		if err != nil {
			return fmt.Errorf("failed to load profile: %w", err)
		}

		cfg = c
	} else {
		c, err := cmd.loadEncryptedProfile()
		if err != nil {
			return err
		}

		cfg = c
	}

	// Resolve AMT/MEBx/MPS passwords — generate random ones when the profile requests it.
	amtPassword, mebxPassword, mpsPassword, err := profile.ResolvePasswords(&cfg)
	if err != nil {
		return fmt.Errorf("failed to resolve passwords: %w", err)
	}

	hasCIRA := profileHasCIRA(&cfg)

	// Register device with console before activation (no-op if no auth endpoint)
	consoleBaseURL, token, guid, err := cmd.resolveConsoleAuth(ctx)
	if err != nil {
		return err
	}

	if consoleBaseURL != "" {
		// Already-activated device with TLS not decided by the profile: read its live TLS state, then release before orchestration.
		if cmd.ControlMode != AMTControlModePreProvisioning && !cmd.tlsResolvedFromProfile(&cfg) {
			// Prompt for the AMT password (if not supplied) so we can read TLS over WSMAN; ctx.AMTPassword is reused by the orchestrator.
			if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
				log.Warnf("Could not obtain AMT password for TLS read; device TLS settings will default to off: %v", err)
			}

			if err := cmd.EnsureWSMAN(ctx); err != nil {
				log.Warnf("WSMAN setup failed; device TLS settings will default to off: %v", err)
			}
		}

		addErr := cmd.addDeviceToConsole(ctx, consoleBaseURL, token, guid, amtPassword, mebxPassword, mpsPassword, hasCIRA, profileConnectionType(hasCIRA), &cfg)

		if cmd.WSMan != nil {
			cmd.WSMan.Close()
			cmd.WSMan = nil
		}

		if addErr != nil {
			return fmt.Errorf("failed to add device to console: %w", addErr)
		}
	}

	// Store resolved AMT password in ctx so postActivationSync WSMAN TLS probe works.
	if strings.TrimSpace(ctx.AMTPassword) == "" && amtPassword != "" {
		ctx.AMTPassword = amtPassword
	}

	// Release any LME/MEI handle this command holds before orchestration; the
	// in-process steps each open their own handle and would otherwise fail with
	// EBUSY ("mei connect busy" → "device or resource busy"). Whether the held
	// handle actually blocks a step depends on the OS and the LMS build, so this
	// close reproduces as a failure only on some combinations — do not remove it
	// as dead code because a given machine survives without it.
	if cmd.WSMan != nil {
		cmd.WSMan.Close()
		cmd.WSMan = nil
	}

	orch := orchestrator.NewProfileOrchestrator(cfg, ctx.AMTPassword, cmd.MEBxPassword, ctx.SkipAMTCertCheck)
	orch.SetActivator(cmd.localActivator)

	// Sync deviceInfo after activation completes (success or failure)
	defer cmd.postActivationSync(ctx, consoleBaseURL, token, guid)

	if err := orch.ExecuteProfile(); err != nil {
		// When CIRA configuration fails, clear the MPS password from the console
		if errors.Is(err, orchestrator.ErrCIRAConfiguration) && mpsPassword != "" {
			cmd.clearMPSPasswordFromConsole(ctx, consoleBaseURL, token, guid)
		}

		return err
	}

	log.Info("Profile fullflow completed successfully")

	return nil
}

// driveRun runs the nested activate command; replaced in tests.
var driveRun = drive.Run

// localActivator runs the profile's activation step in-process as a local
// activate command, as "rpc activate --local --ccm|--acm" did in a child. The
// nested command inherits the outer command's SkipIPRenew, which the old
// child read from the same RPC_SKIPIPRENEW / config.yaml source. The context
// has no Console auth flags: unlike the old child, which inherited AUTH_* env
// and registered a second time, the nested activation never touches Console;
// the outer flow registers once.
func (cmd *ActivateCmd) localActivator(a orchestrator.LocalActivation) error {
	nested := &ActivateCmd{
		Local:               true,
		CCM:                 !a.ACM,
		ACM:                 a.ACM,
		ProvisioningCert:    a.ProvisioningCert,
		ProvisioningCertPwd: a.ProvisioningCertPassword,
		MEBxPassword:        a.MEBxPassword,
		SkipIPRenew:         cmd.SkipIPRenew,
	}

	ctx := &commands.Context{
		AMTPassword:      a.AMTPassword,
		SkipAMTCertCheck: a.SkipAMTCertCheck,
	}

	return driveRun(nested, ctx)
}

// loadEncryptedProfile decrypts a local profile file using the provided key
func (cmd *ActivateCmd) loadEncryptedProfile() (config.Configuration, error) {
	if cmd.Key == "" {
		return config.Configuration{}, fmt.Errorf("missing --key for encrypted profile file")
	}

	crypto := security.Crypto{EncryptionKey: cmd.Key}

	cfg, err := crypto.ReadAndDecryptFile(cmd.Profile)
	if err != nil {
		return config.Configuration{}, fmt.Errorf("failed to decrypt profile: %w", err)
	}

	return cfg, nil
}

// looksLikeFilePath determines if the provided string looks like a file path (absolute, relative, UNC, or has an extension)
func looksLikeFilePath(p string) bool {
	if p == "" {
		return false
	}
	// UNC path or drive letter or contains path separators
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, `\\`) || strings.ContainsAny(p, `/\\`) {
		return true
	}
	// Has a known profile extension
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".yaml", ".yml", ".json", ".enc", ".bin":
		return true
	}

	return false
}

// resolveConsoleAuth authenticates with the console and resolves the device GUID using AuthEndpoint.
func (cmd *ActivateCmd) resolveConsoleAuth(ctx *commands.Context) (consoleBaseURL, token, guid string, err error) {
	if ctx.AuthEndpoint == "" {
		return "", "", "", nil
	}

	lower := strings.ToLower(ctx.AuthEndpoint)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", "", "", nil
	}

	parsed, err := url.Parse(ctx.AuthEndpoint)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid auth endpoint URL: %w", err)
	}

	consoleBaseURL = fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

	token = ctx.AuthToken
	if token == "" {
		token, err = profile.Authenticate(consoleBaseURL, ctx.AuthUsername, ctx.AuthPassword, ctx.AuthEndpoint, ctx.SkipCertCheck, 0)
		if err != nil {
			return "", "", "", fmt.Errorf("console authentication failed: %w", err)
		}
	}

	guid = cmd.UUID
	if guid == "" && ctx.AMTCommand != nil {
		guid, err = ctx.AMTCommand.GetUUID()
		if err != nil {
			return "", "", "", fmt.Errorf("failed to get device UUID: %w", err)
		}
	}

	return consoleBaseURL, token, guid, nil
}

// runLocalActivation executes local activation using the local service
func (cmd *ActivateCmd) runLocalActivation(ctx *commands.Context) error {
	// Create local activation command with current flags
	localCmd := LocalActivateCmd{
		AMTBaseCmd:          cmd.AMTBaseCmd, // Copy the base command with password
		LocalFlag:           cmd.Local,      // Set for backwards compatibility
		CCM:                 cmd.CCM,
		ACM:                 cmd.ACM,
		DNS:                 cmd.DNS,
		Hostname:            cmd.Hostname,
		ProvisioningCert:    cmd.ProvisioningCert,
		ProvisioningCertPwd: cmd.ProvisioningCertPwd,
		MEBxPassword:        cmd.MEBxPassword,
		FriendlyName:        cmd.FriendlyName,
		SkipIPRenew:         cmd.SkipIPRenew,
		StopConfig:          cmd.StopConfig,
	}

	// Validate and execute the local command
	if err := localCmd.Validate(); err != nil {
		return err
	}

	// Register device with console before activation (no-op if no auth endpoint).
	consoleBaseURL, token, guid, err := cmd.resolveConsoleAuth(ctx)
	if err != nil {
		return err
	}

	if consoleBaseURL != "" {
		cfg := &config.Configuration{}

		// For already-activated devices (not in pre-provisioning), query current TLS state
		// before registration so Console has correct connection settings.
		if cmd.ControlMode != AMTControlModePreProvisioning {
			log.Debug("Device already activated, checking current TLS settings before registration")

			if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
				log.Warnf("Could not obtain AMT password for TLS check; device TLS settings will default to off: %v", err)
			} else if err := cmd.EnsureWSMAN(ctx); err != nil {
				log.Warnf("WSMAN setup failed for TLS check; device TLS settings will default to off: %v", err)
			}
		}

		// No profile here, so nothing says whether the device uses CIRA: send no
		// connectionType and let Console derive it for a new record.
		if err := cmd.addDeviceToConsole(ctx, consoleBaseURL, token, guid, ctx.AMTPassword, "", "", false, "", cfg); err != nil {
			return fmt.Errorf("failed to add device to console: %w", err)
		}

		// Close WSMAN before activation to avoid handle conflicts
		if cmd.WSMan != nil {
			cmd.WSMan.Close()
			cmd.WSMan = nil
		}
	}

	err = localCmd.Run(ctx)

	// Sync deviceInfo and TLS settings after activation completes
	cmd.postActivationSync(ctx, consoleBaseURL, token, guid)

	return err
}

// postActivationSync performs a best-effort refresh of deviceInfo and TLS settings after activation.
// For ACM activation, TLS is configured during activation, so we update Console with the new TLS state.
// Any failures are logged but do not change the activation result.
func (cmd *ActivateCmd) postActivationSync(ctx *commands.Context, consoleBaseURL, token, guid string) {
	if consoleBaseURL == "" {
		return
	}

	log.Debug("Post-activation sync: updating device info and TLS settings")

	endpoint := commands.BuildDevicesEndpoint(ctx.DevicesEndpoint, consoleBaseURL)

	// Update TLS connection settings which may have changed during activation
	if err := cmd.updateTLSSettingsAfterActivation(ctx, consoleBaseURL, token, guid); err != nil {
		log.Warnf("Post-activation TLS settings update failed: %v", err)
	}

	// Reuse the WSMAN client regardless of whether the Console TLS update above
	// succeeded: EnsureWSMAN may have established a usable connection even if the
	// subsequent Console PATCH failed, and that connection is still valid for
	// collecting TLS/802.1x discovery fields below.
	syncWSMAN := cmd.GetWSManClient()

	// Sync deviceInfo fields (FW version, OS info, discovery data)
	if err := commands.SyncDeviceInfoHelper(ctx, &cmd.AMTBaseCmd, syncWSMAN, endpoint, token, guid); err != nil {
		log.Warnf("Post-activation deviceInfo sync failed: %v", err)
	}
}

// updateTLSSettingsAfterActivation queries the current TLS state and updates Console device record.
// This is critical for ACM activation where TLS gets configured during the activation process.
func (cmd *ActivateCmd) updateTLSSettingsAfterActivation(ctx *commands.Context, consoleBaseURL, token, guid string) error {
	log.Debug("Querying current TLS settings for post-activation update")

	forceTLSForACM := cmd.shouldForceTLSFallback(ctx)

	// Reinitialize WSMAN to query post-activation TLS state
	if cmd.WSMan != nil {
		cmd.WSMan.Close()
		cmd.WSMan = nil
	}

	if err := cmd.EnsureWSMAN(ctx); err != nil {
		// WSMAN not available. For ACM activations, force TLS on as a safe fallback
		// because ACM provisioning enables TLS and Console operations depend on it.
		if !forceTLSForACM {
			log.Debugf("Skipping TLS settings update: WSMAN not available: %v", err)

			return nil
		}

		log.Warnf("WSMAN unavailable after ACM activation; forcing TLS settings update: %v", err)

		return cmd.updateConsoleTLSSettings(ctx, consoleBaseURL, token, guid, true, true)
	}

	// Query current TLS settings from AMT firmware
	cfg := &config.Configuration{} // Empty config - we're checking actual AMT state

	useTLS, allowSelfSigned := cmd.resolveTLSFlags(cfg)
	if forceTLSForACM && !useTLS {
		log.Warn("ACM activation completed but TLS probe reported disabled; forcing TLS settings for Console")

		useTLS = true
		allowSelfSigned = true
	}

	log.Debugf("Post-activation TLS state: useTLS=%v allowSelfSigned=%v", useTLS, allowSelfSigned)

	return cmd.updateConsoleTLSSettings(ctx, consoleBaseURL, token, guid, useTLS, allowSelfSigned)
}

// shouldForceTLSFallback determines whether post-activation TLS must be forced for Console.
// This is true for explicit ACM activations and profile flows that end in ACM.
func (cmd *ActivateCmd) shouldForceTLSFallback(ctx *commands.Context) bool {
	if cmd.ACM || cmd.ControlMode == AMTControlModeACM {
		return true
	}

	if ctx == nil || ctx.AMTCommand == nil {
		return false
	}

	mode, err := ctx.AMTCommand.GetControlMode()
	if err != nil {
		log.Debugf("Unable to determine control mode for TLS fallback: %v", err)

		return false
	}

	return mode == AMTControlModeACM
}

func (cmd *ActivateCmd) updateConsoleTLSSettings(ctx *commands.Context, consoleBaseURL, token, guid string, useTLS, allowSelfSigned bool) error {
	hostname := cmd.Hostname
	if strings.TrimSpace(hostname) == "" {
		hostname = getLocalIP()
		if hostname == "" {
			return fmt.Errorf("failed to determine hostname: no hostname provided and local IP detection failed")
		}
	}

	return device.UpdateDeviceTLSSettings(device.TLSSettingsUpdate{
		ConsoleBaseURL:  consoleBaseURL,
		Token:           token,
		TenantID:        ctx.TenantID,
		GUID:            guid,
		Hostname:        hostname,
		Username:        utils.AMTUserName,
		UseTLS:          useTLS,
		AllowSelfSigned: allowSelfSigned,
		SkipCertCheck:   ctx.SkipCertCheck,
		DevicesEndpoint: ctx.DevicesEndpoint,
	})
}
