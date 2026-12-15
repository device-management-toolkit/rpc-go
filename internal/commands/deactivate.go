/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"

	"github.com/device-management-toolkit/rpc-go/v2/internal/certs"
	"github.com/device-management-toolkit/rpc-go/v2/internal/device"
	"github.com/device-management-toolkit/rpc-go/v2/internal/profile"
	"github.com/device-management-toolkit/rpc-go/v2/internal/rps"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// Control mode constants for better readability
const (
	ControlModeCCM = 1
	ControlModeACM = 2
)

// provisioningStateInProvisioning is the HECI provisioning-state value for a
// device that began but never finished activation: a control mode is set but the
// flow never reached "provisioned". Such a device exposes a mutual-TLS port on
// :16993 that rpc has no client certificate for, so a WSMAN deactivate can never
// complete — it must be recovered over HECI instead.
const provisioningStateInProvisioning = 1

// amtStatusSuccess is the firmware status string a successful HECI command
// reports in its response.
const amtStatusSuccess = "AMT_STATUS_SUCCESS"

// setupTLSConfig creates TLS configuration if local TLS is enforced
func (cmd *DeactivateCmd) setupTLSConfig(ctx *Context) *tls.Config {
	tlsConfig := &tls.Config{}

	if cmd.LocalTLSEnforced {
		controlMode := cmd.GetControlMode()
		tlsConfig = certs.GetTLSConfig(&controlMode, nil, ctx.SkipAMTCertCheck, nil)
	}

	return tlsConfig
}

// DeactivateCmd represents the deactivate command
type DeactivateCmd struct {
	AMTBaseCmd
	Local              bool   `help:"Execute command to AMT directly without cloud interaction" short:"l"`
	PartialUnprovision bool   `help:"Partially unprovision the device. Only supported with -local flag" name:"partial"`
	URL                string `help:"Server URL for remote deactivation" short:"u"`
	Force              bool   `help:"Force deactivation even if device is not matched in MPS" short:"f"`
	UUID               string `help:"UUID override" name:"uuid"`
	TLSTunnel          bool   `help:"Tunnel TLS to AMT through RPS (enabled by default; rpc-go forwards plain bytes on the TLS port)" name:"tls-tunnel" default:"true"`
}

// RequiresAMTPassword indicates whether this command requires AMT password.
func (cmd *DeactivateCmd) RequiresAMTPassword() bool {
	// CCM deactivation uses HECI Unprovision directly — no password or WSMAN needed.
	if cmd.Local && cmd.GetControlMode() == ControlModeCCM {
		return false
	}

	return cmd.Local || cmd.URL != ""
}

// Validate implements Kong's extensible validation interface for business logic validation
func (cmd *DeactivateCmd) Validate() error {
	// deactivate locally then delete device from db — allow with --local
	if cmd.URL != "" {
		lower := strings.ToLower(cmd.URL)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			// HTTP console flow — partial unprovision not supported
			if cmd.PartialUnprovision {
				return fmt.Errorf("partial unprovisioning is not supported with HTTP(S) --url")
			}

			return nil
		}
	}

	// Ensure either local mode or URL is provided, but not both
	if cmd.Local && cmd.URL != "" {
		return fmt.Errorf("provide either a 'url' or a 'local', but not both")
	}

	// Ensure at least one mode is selected
	if !cmd.Local && cmd.URL == "" {
		return fmt.Errorf("-u flag is required when not using local mode")
	}

	// Business logic validation: partial unprovision only works with local mode
	if cmd.PartialUnprovision && !cmd.Local {
		return fmt.Errorf("partial unprovisioning is only supported with local flag")
	}

	return nil
}

// Run executes the deactivate command
func (cmd *DeactivateCmd) Run(ctx *Context) error {
	if cmd.URL != "" {
		lower := strings.ToLower(cmd.URL)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			return cmd.executeHttpConsoleDeactivate(ctx)
		}
	}

	// Resolve AMT password (only when required)
	if cmd.RequiresAMTPassword() {
		if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
			return err
		}

		if cmd.Local { // local path needs WSMAN
			if err := cmd.EnsureWSMAN(ctx); err != nil {
				return err
			}
		}
	}

	if cmd.Local {
		// Resolve GUID before deactivation — AMT won't respond after unprovision.
		guid, guidErr := cmd.resolveGUID(ctx)
		if guidErr != nil && (isHTTPURL(ctx.AuthEndpoint) || (strings.TrimSpace(ctx.AuthToken) != "" && isHTTPURL(ctx.DevicesEndpoint))) {
			log.Warnf("Could not resolve device GUID for console cleanup: %v", guidErr)
		}

		deactivateErr := cmd.executeLocalDeactivate(ctx)

		if guid != "" {
			// Prefer auth-endpoint to derive the console base URL.
			// Fall back to devices-endpoint when a direct auth token is provided.
			baseSource := ""
			if isHTTPURL(ctx.AuthEndpoint) {
				baseSource = ctx.AuthEndpoint
			} else if strings.TrimSpace(ctx.AuthToken) != "" && isHTTPURL(ctx.DevicesEndpoint) {
				baseSource = ctx.DevicesEndpoint
			}

			if baseSource != "" {
				consoleBaseURL, baseErr := parseBaseURL(baseSource)
				if baseErr != nil {
					log.Warnf("Skipping post-deactivation sync: invalid console URL: %v", baseErr)
				} else {
					token, tokenErr := cmd.authenticateWithConsole(ctx, consoleBaseURL)
					if tokenErr != nil {
						log.Warnf("Skipping post-deactivation sync: console authentication failed: %v", tokenErr)
					} else {
						// Cache exchanged tokens so follow-up cleanup does not re-authenticate.
						if strings.TrimSpace(ctx.AuthToken) == "" {
							ctx.AuthToken = token
						}

						cmd.postDeactivationSync(ctx, consoleBaseURL, token, guid)
					}
				}
			}
		}

		if deactivateErr != nil {
			return deactivateErr
		}

		return cmd.deleteDeviceFromConsole(ctx, guid)
	}

	// For remote deactivation via RPS
	return cmd.executeRemoteDeactivate(ctx)
}

// executeRemoteDeactivate handles remote deactivation via RPS
func (cmd *DeactivateCmd) executeRemoteDeactivate(ctx *Context) error {
	// Create RPS request
	req := &rps.Request{
		Command:          utils.CommandDeactivate,
		URL:              cmd.URL,
		Password:         ctx.AMTPassword,
		LogLevel:         ctx.LogLevel,
		JsonOutput:       ctx.JsonOutput,
		Verbose:          ctx.Verbose,
		SkipCertCheck:    ctx.SkipCertCheck,
		SkipAmtCertCheck: ctx.SkipAMTCertCheck,
		Force:            cmd.Force,
		TenantID:         ctx.TenantID,
		LocalTlsEnforced: cmd.LocalTLSEnforced,
		ControlMode:      cmd.ControlMode,
		TLSTunnel:        cmd.TLSTunnel,
	}

	// Execute via RPS
	return rps.ExecuteCommand(req)
}

// authenticate, then deactivate locally and delete device from db.
func (cmd *DeactivateCmd) executeHttpConsoleDeactivate(ctx *Context) error {
	consoleBaseURL, err := parseBaseURL(cmd.URL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	token, err := cmd.authenticateWithConsole(ctx, consoleBaseURL)
	if err != nil {
		return fmt.Errorf("console authentication failed: %w", err)
	}

	guid, guidErr := cmd.resolveGUID(ctx)
	if guidErr != nil {
		log.Warnf("Could not resolve device GUID for console cleanup: %v", guidErr)
	}

	// Ensure AMT password for local deactivation
	if err := cmd.EnsureAMTPassword(ctx, cmd); err != nil {
		return err
	}

	if err := cmd.EnsureWSMAN(ctx); err != nil {
		return err
	}

	// Perform local deactivation
	deactivateErr := cmd.executeLocalDeactivate(ctx)

	if guid != "" {
		cmd.postDeactivationSync(ctx, consoleBaseURL, token, guid)
	}

	if deactivateErr != nil {
		return deactivateErr
	}

	// Console cleanup — skip if GUID is not available.
	if guid == "" {
		log.Warn("Skipping console device deletion: device GUID is not available")

		return nil
	}

	if err := device.DeleteDevice(consoleBaseURL, token, ctx.TenantID, guid, ctx.SkipCertCheck, ctx.DevicesEndpoint); err != nil {
		return fmt.Errorf("device deactivated but failed to delete from console: %w", err)
	}

	return nil
}

// postDeactivationSync syncs device info after a deactivation attempt and before device deletion.
// Auto-register is disabled here: the device is about to be deleted, so a 404 must
// not recreate the record only for the following DELETE to remove it again.
func (cmd *DeactivateCmd) postDeactivationSync(ctx *Context, consoleBaseURL, token, guid string) {
	if strings.TrimSpace(consoleBaseURL) == "" || strings.TrimSpace(guid) == "" {
		return
	}

	endpoint := BuildDevicesEndpoint(ctx.DevicesEndpoint, consoleBaseURL)

	if err := SyncDeviceInfoHelper(ctx, &cmd.AMTBaseCmd, nil, endpoint, token, guid, WithAutoRegister(false)); err != nil {
		log.Warnf("Post-deactivation sync failed: %v", err)
	}
}

// authenticateWithConsole obtains a bearer token from the console using the provided credentials.
func (cmd *DeactivateCmd) authenticateWithConsole(ctx *Context, consoleBaseURL string) (string, error) {
	// Direct token provided — use it
	if token := strings.TrimSpace(ctx.AuthToken); token != "" {
		log.Debug("Using provided authentication token")

		return token, nil
	}

	if ctx.AuthNotRequired {
		return "", nil
	}

	// Username/password — exchange for a token
	if ctx.AuthUsername != "" && ctx.AuthPassword != "" {
		log.Debugf("Exchanging credentials for authentication token")

		token, err := profile.Authenticate(consoleBaseURL, ctx.AuthUsername, ctx.AuthPassword, ctx.AuthEndpoint, ctx.SkipCertCheck, 0)
		if err != nil {
			return "", err
		}

		if token == "" {
			ctx.AuthNotRequired = true

			log.Warn("server did not require authentication; continuing without a token")
		} else {
			log.Debug("Authentication successful, token received")
		}

		return token, nil
	}

	return "", fmt.Errorf("authentication required: provide --auth-token or --auth-username and --auth-password")
}

// resolveGUID determines the device GUID from the command flags or the AMT hardware.
func (cmd *DeactivateCmd) resolveGUID(ctx *Context) (string, error) {
	if cmd.UUID != "" {
		return cmd.UUID, nil
	}

	if ctx.AMTCommand != nil {
		guid, err := ctx.AMTCommand.GetUUID()
		if err != nil {
			return "", fmt.Errorf("failed to get device UUID: %w", err)
		}

		return guid, nil
	}

	return "", fmt.Errorf("unable to determine device GUID; provide --uuid")
}

// deleteDeviceFromConsole deletes the device from the console using AuthEndpoint.
// guid must be resolved before deactivation since AMT is unavailable afterwards.
func (cmd *DeactivateCmd) deleteDeviceFromConsole(ctx *Context, guid string) error {
	if guid == "" {
		log.Warn("Skipping console device deletion: device GUID is not available")

		return nil
	}

	baseSource := ""
	if isHTTPURL(ctx.AuthEndpoint) {
		baseSource = ctx.AuthEndpoint
	} else if strings.TrimSpace(ctx.AuthToken) != "" && isHTTPURL(ctx.DevicesEndpoint) {
		// Token-only cleanup can use devices-endpoint as the URL source.
		baseSource = ctx.DevicesEndpoint
	}

	if baseSource == "" {
		return nil
	}

	consoleBaseURL, err := parseBaseURL(baseSource)
	if err != nil {
		return fmt.Errorf("invalid console URL: %w", err)
	}

	token := strings.TrimSpace(ctx.AuthToken)
	if token == "" {
		token, err = cmd.authenticateWithConsole(ctx, consoleBaseURL)
		if err != nil {
			return fmt.Errorf("console authentication failed: %w", err)
		}

		ctx.AuthToken = token
	}

	if err := device.DeleteDevice(consoleBaseURL, token, ctx.TenantID, guid, ctx.SkipCertCheck, ctx.DevicesEndpoint); err != nil {
		return fmt.Errorf("device deactivated but failed to delete from console: %w", err)
	}

	return nil
}

// executeLocalDeactivate handles local deactivation
func (cmd *DeactivateCmd) executeLocalDeactivate(ctx *Context) error {
	// Use the control mode already retrieved in AMTBaseCmd.AfterApply()
	controlMode := cmd.GetControlMode()

	// Deactivate based on the control mode
	switch controlMode {
	case ControlModeCCM:
		if cmd.PartialUnprovision {
			return fmt.Errorf("partial unprovisioning is only supported in ACM mode")
		}

		return cmd.deactivateCCM(ctx)
	case ControlModeACM:
		return cmd.deactivateACM(ctx)
	default:
		log.Error("Deactivation failed. Device control mode: " + utils.InterpretControlMode(controlMode))

		return utils.UnableToDeactivate
	}
}

// deactivateACM handles ACM mode deactivation
func (cmd *DeactivateCmd) deactivateACM(ctx *Context) error {
	// Execute deactivation operation
	if cmd.PartialUnprovision {
		return cmd.executePartialUnprovision()
	}

	return cmd.executeFullUnprovision(ctx)
}

// executePartialUnprovision performs partial unprovision operation
func (cmd *DeactivateCmd) executePartialUnprovision() error {
	_, err := cmd.WSMan.PartialUnprovision()
	if err != nil {
		log.Error("Status: Unable to partially deactivate ", err)

		return utils.UnableToDeactivate
	}

	log.Info("Status: Device partially deactivated")

	return nil
}

// executeFullUnprovision performs full unprovision operation
func (cmd *DeactivateCmd) executeFullUnprovision(ctx *Context) error {
	_, err := cmd.WSMan.Unprovision(1)
	if err == nil {
		log.Info("Status: Device deactivated")

		return nil
	}

	// A device that halted mid-activation ("in provisioning") exposes a mutual-TLS
	// port on :16993 that rpc has no client certificate for, so the WSMAN
	// Unprovision above can never complete (it fails at the TLS handshake). That
	// stuck half-state is recoverable over HECI instead, so fall back to it rather
	// than leaving the device permanently wedged.
	if cmd.provisioningHalted(ctx) {
		return cmd.recoverInProvisioningOverHECI(ctx, err)
	}

	log.Error("Status: Unable to deactivate ", err)

	return utils.UnableToDeactivate
}

// provisioningHalted reports whether the device is stuck "in provisioning" — a
// control mode is set but activation never completed. The provisioning state is
// read over HECI, which is unaffected by the TLS-port state that blocks WSMAN.
func (cmd *DeactivateCmd) provisioningHalted(ctx *Context) bool {
	state, stateErr := ctx.AMTCommand.GetProvisioningState()
	if stateErr != nil {
		log.Debugf("Could not read provisioning state to classify deactivate failure: %v", stateErr)

		return false
	}

	return state == provisioningStateInProvisioning
}

// recoverInProvisioningOverHECI unprovisions a device stuck "in provisioning"
// using HECI, bypassing the WSMAN/TLS path that cannot complete in that state.
func (cmd *DeactivateCmd) recoverInProvisioningOverHECI(ctx *Context, wsmanErr error) error {
	log.Warnf("WSMAN deactivate failed while device is in provisioning (%v); recovering over HECI", wsmanErr)

	state, err := ctx.AMTCommand.Unprovision()

	// Unprovision reports failure through the state in the firmware response as
	// well as through err — deactivateCCM below checks both. Gating on err alone
	// would report a firmware-rejected unprovision as a successful deactivation
	// and skip the StopConfiguration fallback.
	switch {
	case err != nil:
		log.Warnf("HECI unprovision failed for in-provisioning device (%v); stopping incomplete configuration", err)
	case state != 0:
		log.Warnf("HECI unprovision for in-provisioning device reported state %d; stopping incomplete configuration", state)
	default:
		log.Info("Status: Device deactivated")

		return nil
	}

	stopResp, stopErr := ctx.AMTCommand.StopConfiguration()
	if stopErr != nil {
		log.Error("Status: Unable to stop incomplete configuration over HECI ", stopErr)

		return utils.UnableToDeactivate
	}

	if stopResp.Status != amtStatusSuccess {
		log.Errorf("Status: Unable to stop incomplete configuration over HECI: %s", stopResp.Status)

		return utils.UnableToDeactivate
	}

	log.Info("Status: Device deactivated")

	return nil
}

// deactivateCCM handles CCM mode deactivation
func (cmd *DeactivateCmd) deactivateCCM(ctx *Context) error {
	if ctx.AMTPassword != "" {
		log.Warn("AMT password not required for CCM deactivation")
	}

	status, err := ctx.AMTCommand.Unprovision()
	if err != nil || status != 0 {
		log.Error("Status: Failed to deactivate ", err)

		return utils.DeactivationFailed
	}

	log.Info("Status: Device deactivated")

	return nil
}

func isHTTPURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}

	lower := strings.ToLower(rawURL)

	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func parseBaseURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host), nil
}
