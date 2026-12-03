/*********************************************************************
 * Copyright (c) Intel Corporation 2021
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package commands

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alecthomas/kong"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/list"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/amterror"
	cimkvm "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/kvm"
	ipshttp "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/http"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	ipsoptin "github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/optin"
	"github.com/device-management-toolkit/rpc-go/v2/internal/certs"
	"github.com/device-management-toolkit/rpc-go/v2/internal/device"
	"github.com/device-management-toolkit/rpc-go/v2/internal/interfaces"
	localamt "github.com/device-management-toolkit/rpc-go/v2/internal/local/amt"
	"github.com/device-management-toolkit/rpc-go/v2/internal/profile"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
	"golang.org/x/term"
)

// Minimum terminal width at which OutputText switches to a two-column layout.
const twoColumnMinWidth = 150

const (
	notFoundIP         = "Not Found"
	zeroIP             = "0.0.0.0"
	zeroMAC            = "00:00:00:00:00:00"
	statusUnknown      = "unknown"
	statusEnabled      = "enabled"
	statusConnected    = "connected"
	statusUp           = "up"
	statusNotConnected = "not connected"
	statusActive       = "active"
	statusDisabled     = "disabled"
	proxyInfoFQDN      = "FQDN"
	httpRequestTimeout = 10 * time.Second
	// maxDeviceResponseBytes caps how much of a sync reply is read to verify it.
	maxDeviceResponseBytes = 1 << 20
)

var ErrSyncUUIDUnavailable = errors.New("cannot sync: device UUID unavailable (neither HECI nor SMBIOS accessible)")

// Indent constant for consistent text output spacing.
const infoIndent = "  "

// Styling for amtinfo text output.
var (
	infoHeaderStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("39"))

	infoSepStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("236"))

	infoLabelStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("250")).
			Width(30)

	infoGreenStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("78"))

	infoYellowStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("220"))

	infoRedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("168"))

	infoDimStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("243"))

	infoCertNameStyle = lipgloss.NewStyle().
				Bold(true)

	boxBorderColor = lipgloss.Color("238")

	boxBorderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(boxBorderColor).
			Padding(1, 1)

	boxBorderCharStyle = lipgloss.NewStyle().
				Foreground(boxBorderColor)

	boxTitleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("39"))
)

// test seam for SMBIOS UUID fallback in GetAMTInfo.
var getSMBIOSSystemUUID = utils.GetSMBIOSSystemUUID

// test seam for the OEM system serial number read.
var getSystemSerialNumber = utils.GetSystemSerialNumber

// test seam for privilege checking.
var isElevated = utils.IsElevated

func renderInfoHeader(title string) string {
	return "\n" + infoIndent + infoHeaderStyle.Render(title) + "\n" + infoIndent +
		infoSepStyle.Render(strings.Repeat("─", len([]rune(title)))) + "\n"
}

func renderInfoRow(label, value string) string {
	return infoIndent + infoLabelStyle.Render(label) + " " + styledInfoValue(value) + "\n"
}

// renderUnavailableRow renders a field that could not be read, with the reason.
func renderUnavailableRow(label, reason string) string {
	return infoIndent + infoLabelStyle.Render(label) + " " + infoYellowStyle.Render(unavailableValue(reason)) + "\n"
}

func unavailableValue(reason string) string {
	return "Unavailable (" + reason + ")"
}

// serialUnavailableReason returns the short reason shown next to a serial
// number that could not be read.
func serialUnavailableReason(err error) string {
	switch {
	case err == nil, errors.Is(err, utils.ErrSerialNumberUnavailable):
		return "not set by the OEM"
	case errors.Is(err, fs.ErrPermission):
		return "requires elevated privileges"
	default:
		return "could not be read"
	}
}

func localTLSValue(enforced bool) string {
	if enforced {
		return "enforced"
	}

	return "not enforced"
}

func styledInfoValue(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case statusEnabled, statusConnected, statusUp, statusActive,
		"post-provisioning", "admin control mode":
		return infoGreenStyle.Render(value)
	case statusDisabled, statusNotConnected, "down",
		"not activated", statusUnknown:
		return infoRedStyle.Render(value)
	case "in provisioning",
		"client control mode":
		return infoYellowStyle.Render(value)
	default:
		return value
	}
}

// renderTitledBox wraps content in a rounded bordered box with a title
// embedded in the top border, like: ╭─ Title ───────╮.
// If width > 0, the box content is padded to that width.
// If height > 0, content is vertically centered within that height.
func renderTitledBox(title, content string, width, height int) string {
	style := boxBorderStyle
	if width > 0 {
		style = style.Width(width)
	}

	if height > 0 {
		style = style.Height(height).AlignVertical(lipgloss.Center)
	}

	box := style.Render(content)

	lines := strings.Split(box, "\n")
	if len(lines) < 3 {
		return box
	}

	// Compute visual (printable) width of the original top border.
	topWidth := lipgloss.Width(lines[0])

	styledTitle := boxTitleStyle.Render(" " + title + " ")
	titleWidth := lipgloss.Width(styledTitle)

	// Need room for: left corner (1) + one leading dash (1) + title + right corner (1).
	if 3+titleWidth > topWidth {
		return box
	}

	remaining := topWidth - 3 - titleWidth
	lines[0] = boxBorderCharStyle.Render("╭─") + styledTitle +
		boxBorderCharStyle.Render(strings.Repeat("─", remaining)+"╮")

	return strings.Join(lines, "\n")
}

func indentBlock(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}

	return strings.Join(lines, "\n")
}

// AmtInfoCmd represents the amtinfo command with Kong CLI binding
type AmtInfoCmd struct {
	AMTBaseCmd

	// Version information flags
	Ver bool `help:"Show AMT Version" short:"r"`
	Bld bool `help:"Show Build Number" short:"b"`
	Sku bool `help:"Show Product SKU" short:"s"`

	// Identity flags
	SerialNumber bool `help:"Show OEM system serial number" name:"serialNumber"`
	UUID         bool `help:"Show Unique Identifier" short:"u"`
	UPID         bool `help:"Show Intel Unique Platform ID"`
	TEP          bool `help:"Show Intel Trusted Endpoint Provisioning (TEP) status" name:"tep"`
	Mode         bool `help:"Show Current Control Mode" short:"m"`
	ProvState    bool `help:"Show Provisioning State" name:"provisioningState" short:"p"`

	// Network flags
	DNS      bool `help:"Show Domain Name Suffix" short:"d"`
	Hostname bool `help:"Show OS Hostname"`
	Lan      bool `help:"Show LAN Settings" short:"l"`

	// Status flags
	Ras     bool `help:"Show Remote Access Status" short:"a"`
	OpState bool `help:"Show AMT Operational State" name:"operationalState"`

	// Certificate flags
	Cert     bool `help:"Show System Certificate Hashes" short:"c"`
	UserCert bool `help:"Show User Certificates only" name:"userCert"`

	// Proxy flags
	Proxy bool `help:"Show HTTP Proxy Configuration (requires WSMAN)" name:"proxy"`

	// IPv6 flags
	IPv6 bool `help:"Show wired IPv6 status (requires WSMAN)" name:"ipv6"`

	// Special flags
	All bool `help:"Show All AMT Information" short:"A"`

	// Sync to server flags
	Sync bool   `help:"Sync device info to remote server via HTTP PATCH (aliases: --discover, --register)" aliases:"discover,register"`
	URL  string `help:"Endpoint URL of the devices API (e.g., https://mps.example.com/api/v1/devices)" name:"url"`
}

// RequiresAMTPassword indicates whether this command requires AMT password.
// amtinfo never requires a password prompt — it uses the Local System Account (LSA) for WSMAN.
func (cmd *AmtInfoCmd) RequiresAMTPassword() bool {
	return false
}

// BeforeApply is called by Kong before AfterApply. Setting SkipWSMANSetup here
// ensures AMTBaseCmd.AfterApply can tolerate HECI failures for amtinfo.
func (cmd *AmtInfoCmd) BeforeApply() error {
	cmd.SkipWSMANSetup = true
	// amtinfo shows local TLS enforcement in its own output.
	cmd.QuietSetupLogs = true

	return nil
}

// Validate implements Kong's extensible validation interface for business logic validation
func (cmd *AmtInfoCmd) Validate(kctx *kong.Context) error {
	log.Trace("Validating amtinfo command")

	// Basic validation for sync mode
	if cmd.Sync {
		if strings.TrimSpace(cmd.URL) == "" {
			return fmt.Errorf("--url is required when --sync (aliases --discover or --register) is specified")
		}

		if _, err := neturl.ParseRequestURI(cmd.URL); err != nil {
			return fmt.Errorf("invalid --url: %w", err)
		}
		// // Require some form of authentication when syncing
		// if err := cmd.ValidateRequired(true); err != nil {
		// 	return err
		// }
	}

	return nil
}

// HasNoFlagsSet checks if no specific flags are set (meaning show all)
func (cmd *AmtInfoCmd) HasNoFlagsSet() bool {
	return !cmd.SerialNumber && !cmd.Ver && !cmd.Bld && !cmd.Sku && !cmd.UUID && !cmd.UPID && !cmd.TEP && !cmd.Mode && !cmd.ProvState && !cmd.DNS &&
		!cmd.Cert && !cmd.UserCert && !cmd.Ras && !cmd.Lan && !cmd.Hostname && !cmd.OpState && !cmd.Proxy && !cmd.IPv6
}

// Run executes the amtinfo command
func (cmd *AmtInfoCmd) Run(ctx *Context) error {
	log.Trace("Running amtinfo command")

	renderWarnings := ctx.RenderWarnings && !ctx.JsonOutput

	service, result, syncResult, err := cmd.readInfo(ctx, renderWarnings)
	defer service.closeWSMAN()

	if !renderWarnings {
		cmd.logHECIWarning()
	}

	if result == nil {
		return err
	}

	// A permissions failure still shows what was gathered before elevation is
	// offered: readInfo returns it with the result, and Run returns it last.
	syncPermErr := err

	if cmd.Sync && syncPermErr == nil {
		if renderWarnings {
			if _, err := fmt.Fprint(os.Stdout, service.renderWarnings(result, true)); err != nil {
				return err
			}
		}

		if ctx.JsonOutput {
			jsonBytes, err := json.MarshalIndent(syncResult, "", "  ")
			if err != nil {
				return fmt.Errorf("failed to marshal sync result: %w", err)
			}

			fmt.Fprintln(os.Stdout, string(jsonBytes))
		} else {
			message := "Device " + syncResult.Status
			if syncResult.Status == "registration_skipped" {
				message = "Device not found; registration skipped"
			}

			fmt.Fprintf(os.Stdout, "%s (UUID: %s)\n", message, syncResult.UUID)
		}

		// Signal to Execute() that elevation would unlock more data
		if !ctx.JsonOutput && !cmd.HECIAvailable && !isElevated() {
			return utils.IncorrectPermissions
		}

		return nil
	}

	if ctx.JsonOutput {
		if err := service.OutputJSON(os.Stdout, result); err != nil {
			return err
		}

		return syncPermErr
	}

	if ctx.TableOutput {
		if err := service.OutputTable(os.Stdout, result, cmd); err != nil {
			return err
		}
	} else {
		if err := service.OutputText(os.Stdout, result, cmd); err != nil {
			return err
		}
	}

	if syncPermErr != nil {
		return syncPermErr
	}

	// Signal to Execute() that elevation would unlock more data
	return cmd.elevationErr()
}

// Collect returns the information Run prints, without printing it, for
// callers that use amtinfo as a library. Like Run, it syncs the information
// to the devices API when Sync is set. Like Run, it closes the read's WSMAN
// client before returning, so a long-lived process can call it again. That
// client is the command's own (cmd.WSMan) if one is set, even if the read did
// not use it, and otherwise the one the read opened, if any. It returns the
// result together with the error Run returns after printing: the sync's
// permissions failure when the sync failed for lack of elevation, otherwise
// utils.IncorrectPermissions when HECI is unavailable because the process is
// not elevated. Non-fatal diagnostic warnings are returned in InfoResult.Warnings.
func (cmd *AmtInfoCmd) Collect(ctx *Context) (*InfoResult, error) {
	service, result, _, err := cmd.readInfo(ctx, false)
	defer service.closeWSMAN()

	cmd.logHECIWarning()

	if err != nil {
		return result, err
	}

	return result, cmd.elevationErr()
}

func (cmd *AmtInfoCmd) logHECIWarning() {
	if !cmd.HECIAvailable && isElevated() {
		log.Warn("HECI not available, AMT data will be limited")
	}
}

// readInfo reads the AMT information and, when Sync is set, syncs it to the
// devices API. The returned service holds any WSMAN client the read opened.
// The sync result summarizes a successful sync and is nil otherwise.
// The result is nil when the read or the sync failed, except when the sync
// failed for lack of elevation (a utils.CustomError with the
// IncorrectPermissions code): then readInfo returns the result together with
// that error, so the caller can report what was read before the error.
// deferWarnings leaves diagnostics for human-readable output instead of logging them.
func (cmd *AmtInfoCmd) readInfo(ctx *Context, deferWarnings bool) (*InfoService, *InfoResult, *DeviceSyncResult, error) {
	service := NewInfoService(
		ctx.AMTCommand,
		WithJSONOutput(ctx.JsonOutput),
		WithPassword(ctx.AMTPassword),
		WithLocalTLSEnforced(cmd.LocalTLSEnforced),
		WithLocalTLSStatusRead(cmd.LocalTLSStatusRead),
		WithSkipAMTCertCheck(ctx.SkipAMTCertCheck),
		WithWSMANClient(cmd.GetWSManClient()),
		WithHECIAvailable(cmd.HECIAvailable),
	)
	service.deferWarnings = deferWarnings

	// If syncing, ensure we collect full device info regardless of selective flags
	effectiveCmd := cmd
	if cmd.Sync {
		copied := *cmd
		copied.All = true
		effectiveCmd = &copied
	}

	result, err := service.GetAMTInfo(effectiveCmd)
	if err != nil {
		return service, nil, nil, err
	}

	// If requested, sync device info to remote server
	var syncResult *DeviceSyncResult

	if cmd.Sync {
		discovered := true

		syncResult, err = service.SyncDeviceInfoWithResult(ctx, result, cmd.URL, &ctx.ServerAuthFlags, &discovered)
		if err != nil {
			// A permissions failure still shows what was gathered before elevation is offered.
			var customErr utils.CustomError
			if !errors.As(err, &customErr) || customErr.Code != utils.IncorrectPermissions.Code {
				if deferWarnings {
					cmd.logHECIWarning()

					for _, warning := range result.Warnings {
						log.Warn(warning)
					}
				}

				return service, nil, nil, fmt.Errorf("device sync failed: %w", err)
			}

			return service, result, nil, err
		}
	}

	return service, result, syncResult, nil
}

// elevationErr returns utils.IncorrectPermissions when HECI is unavailable
// because the process is not elevated: elevation would unlock more data.
func (cmd *AmtInfoCmd) elevationErr() error {
	if !cmd.HECIAvailable && !isElevated() {
		return utils.IncorrectPermissions
	}

	return nil
}

// InfoResult holds the complete AMT information result
type InfoResult struct {
	SerialNumber      string                       `json:"serialNumber,omitempty"`
	AMT               string                       `json:"amt,omitempty"`
	BuildNumber       string                       `json:"buildNumber,omitempty"`
	SKU               string                       `json:"sku,omitempty"`
	Features          string                       `json:"features,omitempty"`
	UUID              string                       `json:"uuid,omitempty"`
	ControlMode       string                       `json:"controlMode,omitempty"`
	ProvisioningState string                       `json:"provisioningState,omitempty"`
	OperationalState  string                       `json:"operationalState,omitempty"`
	LocalTLSEnforced  *bool                        `json:"localTlsEnforced,omitempty"`
	DNSSuffix         string                       `json:"dnsSuffix,omitempty"`
	DNSSuffixOS       string                       `json:"dnsSuffixOS,omitempty"`
	HostnameOS        string                       `json:"hostnameOS,omitempty"`
	RAS               *amt.RemoteAccessStatus      `json:"ras,omitempty"`
	WiredAdapter      *amt.InterfaceSettings       `json:"wiredAdapter,omitempty"`
	WirelessAdapter   *amt.InterfaceSettings       `json:"wirelessAdapter,omitempty"`
	UPID              *upid.UPID                   `json:"upid,omitempty"`
	TEP               *TEPInfo                     `json:"tep,omitempty"`
	CertificateHashes map[string]amt.CertHashEntry `json:"certificateHashes,omitempty"`
	UserCerts         map[string]UserCert          `json:"userCerts,omitempty"`
	ProxyAccessPoints *[]ProxyAccessPoint          `json:"proxyAccessPoints,omitempty"`
	WiredIPv6         *WiredIPv6Status             `json:"wiredIPv6,omitempty"`
	HECIAvailable     *bool                        `json:"heciAvailable,omitempty"`
	// WSMANUnavailable is the short reason WSMAN-backed fields could not be read.
	WSMANUnavailable string `json:"wsmanUnavailable,omitempty"`
	// mpsUnavailable marks the MPS port as unread, as opposed to not configured.
	mpsUnavailable bool
	// serialUnavailable is the short reason a requested serial number could
	// not be read; text output only.
	serialUnavailable string
	// Warnings holds non-fatal diagnostics, omitted from JSON output.
	Warnings []string `json:"-"`
}

// InfoSnapshot combines the shared amtinfo result with optional management-health
// data: TLS mode, WSMAN availability, redirection, KVM, user consent, CIRA,
// trusted-root inventory, and monitor detection.
type InfoSnapshot struct {
	Info                      *InfoResult
	TLSMode                   string
	WSMANPreflightFailed      bool
	AMTDNSSuffixRead          bool
	OSDNSSuffixRead           bool
	ProvisioningStateRead     bool
	OperationalStateRead      bool
	OperationalStateSupported *bool
	PostActivation            *PostActivationSnapshot
}

type WSMANStatus string

const (
	WSMANStatusAvailable   WSMANStatus = "available"
	WSMANStatusUnavailable WSMANStatus = "unavailable"
)

type PostActivationSnapshot struct {
	WSMANStatus                WSMANStatus
	WSMANMessage               string
	TLSModeRead                bool
	KVMRead                    bool
	KVMState                   string
	KVMEnabledState            int
	RedirectionRead            bool
	RedirectionState           string
	RedirectionListenerEnabled bool
	UserConsentRead            bool
	UserConsent                string
	CIRAConfigRead             bool
	CIRAConfigured             bool
	TrustedRootInventoryRead   bool
	TrustedRootCount           int
	MonitorConnected           *bool
}

// DeviceSyncResult summarizes the outcome of syncing a device.
type DeviceSyncResult struct {
	Status string `json:"status"`
	UUID   string `json:"uuid"`
}

// UserCert represents a user certificate
type UserCert struct {
	Subject                string `json:"subject,omitempty"`
	Issuer                 string `json:"issuer,omitempty"`
	TrustedRootCertificate bool   `json:"trustedRootCertificate,omitempty"`
	ReadOnlyCertificate    bool   `json:"readOnlyCertificate,omitempty"`
}

// ProxyAccessPoint represents an HTTP proxy access point configured in AMT.
type ProxyAccessPoint struct {
	Address          string `json:"address"`
	Port             int    `json:"port"`
	NetworkDnsSuffix string `json:"networkDnsSuffix"`
	InfoFormat       string `json:"infoFormat"`
}

// InfoService provides methods for retrieving and displaying AMT information
type InfoService struct {
	amtCommand       amt.Interface
	jsonOutput       bool
	password         string
	localTLSEnforced bool
	// skipAMTCertCheck controls TLS verification when connecting to AMT/LMS
	skipAMTCertCheck  bool
	wsman             interfaces.WSMANer
	ownsWSMANClient   bool
	wsmanBlocked      bool
	wsmanStatus       WSMANStatus
	wsmanMessage      string
	tlsModeRead       bool
	mpsRead           bool
	mpsCount          int
	mpsHostname       string
	mpsPort           int
	mpsErr            error
	heciAvailable     bool
	cachedControlMode *int
	// deferWarnings lets human-readable CLI output render diagnostics instead of logging them.
	deferWarnings bool
	// autoRegister controls whether a sync that 404s creates the device.
	autoRegister bool
	// localTLSStatusRead is true when localTLSEnforced came from a successful read.
	localTLSStatusRead bool
	// wsmanErr is the first WSMAN failure, used to mark WSMAN-backed fields as unavailable.
	wsmanErr error
	// mpsReadFailed is true when the MPS details could not be read over WSMAN.
	mpsReadFailed bool
}

var newInfoServiceWSMANClient = func() interfaces.WSMANer {
	return localamt.NewGoWSMANMessages(utils.LMSAddress)
}

// InfoServiceOption mutates InfoService construction parameters.
type InfoServiceOption func(*InfoService)

// NewInfoService creates a new InfoService with the given AMT command.
// heciAvailable defaults to true for backward compatibility with existing callers.
func NewInfoService(amtCommand amt.Interface, opts ...InfoServiceOption) *InfoService {
	service := &InfoService{
		amtCommand:       amtCommand,
		jsonOutput:       false,
		password:         "",
		localTLSEnforced: false,
		skipAMTCertCheck: false,
		wsman:            nil,
		heciAvailable:    true,
		autoRegister:     true,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(service)
		}
	}

	return service
}

// WithJSONOutput configures JSON output mode for InfoService.
func WithJSONOutput(enabled bool) InfoServiceOption {
	return func(s *InfoService) {
		s.jsonOutput = enabled
	}
}

// WithPassword configures the AMT password used by InfoService.
func WithPassword(password string) InfoServiceOption {
	return func(s *InfoService) {
		s.password = password
	}
}

// WithLocalTLSEnforced configures local TLS enforcement for LMS detection.
func WithLocalTLSEnforced(enabled bool) InfoServiceOption {
	return func(s *InfoService) {
		s.localTLSEnforced = enabled
	}
}

// WithLocalTLSStatusRead marks the local TLS enforcement value as read from
// AMT. Without it, amtinfo does not report local TLS enforcement.
func WithLocalTLSStatusRead(read bool) InfoServiceOption {
	return func(s *InfoService) {
		s.localTLSStatusRead = read
	}
}

// WithSkipAMTCertCheck configures AMT certificate verification behavior.
func WithSkipAMTCertCheck(skip bool) InfoServiceOption {
	return func(s *InfoService) {
		s.skipAMTCertCheck = skip
	}
}

// WithWSMANClient configures an existing WSMAN client for InfoService.
func WithWSMANClient(wsman interfaces.WSMANer) InfoServiceOption {
	return func(s *InfoService) {
		s.wsman = wsman
		s.ownsWSMANClient = false
	}
}

// CloseOwnedWSMANClient closes a client created by this service, but leaves an injected client to its caller.
func (s *InfoService) CloseOwnedWSMANClient() {
	if s == nil || !s.ownsWSMANClient || s.wsman == nil {
		return
	}

	s.closeWSMAN()
}

// WithHECIAvailable configures whether HECI-dependent reads should run.
func WithHECIAvailable(available bool) InfoServiceOption {
	return func(s *InfoService) {
		s.heciAvailable = available
	}
}

// WithCachedControlMode reuses the control mode already read by AMTBaseCmd.
func WithCachedControlMode(controlMode int) InfoServiceOption {
	return func(s *InfoService) {
		s.cachedControlMode = &controlMode
	}
}

// WithAutoRegister controls whether a sync that 404s registers the device.
// Disable it when the device is about to be removed, so the sync does not
// recreate a record the caller then deletes.
func WithAutoRegister(enabled bool) InfoServiceOption {
	return func(s *InfoService) {
		s.autoRegister = enabled
	}
}

// syncPayload mirrors the expected JSON body for the PATCH request
type syncPayload struct {
	GUID       string         `json:"guid"`
	Hostname   string         `json:"hostname"`
	DeviceInfo syncDeviceInfo `json:"deviceInfo"`
}

type syncDeviceInfo struct {
	SerialNumber         string                   `json:"serialNumber,omitempty"`
	FWVersion            string                   `json:"fwVersion"`
	FWBuild              string                   `json:"fwBuild"`
	FWSku                string                   `json:"fwSku"`
	Discovered           *bool                    `json:"discovered,omitempty"`
	FirstDiscovered      *time.Time               `json:"firstDiscovered,omitempty"`
	CurrentMode          string                   `json:"currentMode"`
	Features             string                   `json:"features"`
	IPAddress            string                   `json:"ipAddress"`
	LastSynced           *time.Time               `json:"lastSynced,omitempty"`
	TLSMode              string                   `json:"tlsMode,omitempty"`
	UPID                 *syncUPIDInfo            `json:"upid,omitempty"`
	AMTEnabledInBIOS     *bool                    `json:"amtEnabledInBIOS,omitempty"`
	MEInterfaceVersion   string                   `json:"meInterfaceVersion,omitempty"`
	DHCPEnabled          *bool                    `json:"dhcpEnabled,omitempty"`
	CertHashes           []string                 `json:"certHashes,omitempty"`
	LMSInstalled         bool                     `json:"lmsInstalled"`
	LMSVersion           string                   `json:"lmsVersion,omitempty"`
	OSName               string                   `json:"osName"`
	OSVersion            string                   `json:"osVersion,omitempty"`
	OSDistro             string                   `json:"osDistro,omitempty"`
	OSDNSSuffix          string                   `json:"dnsSuffixOS,omitempty"`
	CPUModel             string                   `json:"cpuModel,omitempty"`
	OSIPAddress          string                   `json:"osIpAddress,omitempty"`
	EthernetAdapterCount int                      `json:"ethernetAdapterCount,omitempty"`
	MonitorConnected     *bool                    `json:"monitorConnected,omitempty"`
	IEEE8021xEnabled     *bool                    `json:"ieee8021xEnabled,omitempty"`
	IsElevated           *bool                    `json:"isElevated,omitempty"`
	HECIAvailable        *bool                    `json:"heciAvailable,omitempty"`
	MENetwork            *syncMENetwork           `json:"meNetwork,omitempty"`
	OSNetwork            *utils.OSNetworkAdapters `json:"osNetwork,omitempty"`
	PlatformAdapters     *utils.PlatformAdapters  `json:"platformAdapters,omitempty"`
}

type syncUPIDInfo struct {
	CSMEId            string `json:"csmeId,omitempty"`
	OEMId             string `json:"oemId,omitempty"`
	OEMPlatformIdType string `json:"oemPlatformIdType,omitempty"`
}

type syncMENetwork struct {
	Wired    *syncMEInterface `json:"wired,omitempty"`
	Wireless *syncMEInterface `json:"wireless,omitempty"`
}

type syncMEInterface struct {
	IPAddress   string `json:"ipAddress,omitempty"`
	DHCPEnabled *bool  `json:"dhcpEnabled,omitempty"`
	DHCPMode    string `json:"dhcpMode,omitempty"`
	LinkStatus  string `json:"linkStatus,omitempty"`
	MACAddress  string `json:"macAddress,omitempty"`
}

// SyncDeviceInfo sends a PATCH to the provided endpoint URL with the device info payload.
// The urlArg is expected to be a full URL to the devices endpoint (e.g., https://mps.example.com/api/v1/devices).
//
// Note: Sync uses HTTP REST API (not WebSocket) for one-way device info updates to Console.
// WebSocket (ws/wss) is only used for legacy RPS activation flows (see internal/rps package).
//
// The discovered parameter indicates the source of the device record:
//   - discovered=true: device was auto-discovered via inventory sync (e.g., `amtinfo --sync`)
//   - discovered=false: device was explicitly provisioned via activation workflow
//   - discovered=nil: if 404 occurs during sync, defaults to true for auto-registration
//
// This flag is set only once during device creation and does not change thereafter.
func (s *InfoService) SyncDeviceInfo(ctx *Context, result *InfoResult, urlArg string, auth *ServerAuthFlags, discovered *bool) error {
	_, err := s.SyncDeviceInfoWithResult(ctx, result, urlArg, auth, discovered)

	return err
}

// SyncDeviceInfoWithResult sends device information to the server and returns a concise outcome.
func (s *InfoService) SyncDeviceInfoWithResult(ctx *Context, result *InfoResult, urlArg string, auth *ServerAuthFlags, discovered *bool) (*DeviceSyncResult, error) {
	// Without a usable UUID (neither HECI nor SMBIOS available), we cannot identify the device.
	if result == nil || strings.TrimSpace(result.UUID) == "" {
		// Both sources need root on most Linux systems, so report it as a permissions
		// failure and let cli.Execute offer to elevate.
		if !isElevated() {
			permErr := utils.IncorrectPermissions
			permErr.Details = ErrSyncUUIDUnavailable.Error()

			return nil, permErr
		}

		return nil, ErrSyncUUIDUnavailable
	}

	if utils.IsKnownInvalidUUID(result.UUID) {
		return nil, fmt.Errorf("cannot sync: invalid device UUID sentinel value")
	}

	// Use the provided URL directly as the target endpoint
	endpoint := urlArg

	payload := syncPayload{
		GUID:     result.UUID,
		Hostname: s.getCreateHostname(result),
		DeviceInfo: syncDeviceInfo{
			SerialNumber: result.SerialNumber,
			FWVersion:    result.AMT,
			FWBuild:      result.BuildNumber,
			FWSku:        result.SKU,
			// Discovered is NOT set here - only sent during device creation, never in updates
			CurrentMode:  result.ControlMode,
			Features:     result.Features,
			IPAddress:    bestIPAddress(result),
			LMSInstalled: utils.DetectLMS(s.localTLSEnforced),
		},
	}

	// lastSynced advances on every sync (discovered true or false). Because this
	// is the only sync entry point, non-sync operations (AMT password, tags, etc.)
	// never touch it. The same timestamp is reused for the 404 create below so the
	// created record and the retried PATCH agree.
	now := time.Now().UTC()
	payload.DeviceInfo.LastSynced = &now

	// Populate additional discovery fields
	s.populateDiscoveryFields(&payload.DeviceInfo, result)

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal sync payload: %w", err)
	}

	httpClient := s.newHTTPClient(ctx.SkipCertCheck, endpoint)

	authToken, err := s.getAuthToken(endpoint, auth, ctx.SkipCertCheck)
	if err != nil {
		return nil, err
	}

	log.Debugf("attempting to sync device %s to %s", result.UUID, endpoint)

	// Try PATCH request
	resp, err := device.DoJSONRequest(context.Background(), httpClient, http.MethodPatch, endpoint, authToken, ctx.TenantID, body)
	if err != nil {
		log.Debugf("PATCH request failed: %v", err)

		return nil, err
	}

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if !s.autoRegister {
			log.Infof("device %s not found (HTTP 404); skipping registration", result.UUID)

			return &DeviceSyncResult{Status: "registration_skipped", UUID: result.UUID}, nil
		}

		log.Debugf("device %s not found (HTTP 404), attempting to register device", result.UUID)

		// 404 fallback: auto-register the device.
		// Discovered flag is set only during device creation (POST), never in updates (PATCH).
		// If not explicitly provided, default to true for auto-discovered devices.
		if discovered == nil {
			autoDiscovered := true
			discovered = &autoDiscovered
		}

		created, err := s.createDevice(httpClient, endpoint, result, authToken, ctx.TenantID, discovered, now)
		if err != nil {
			log.Debugf("device registration (POST) failed: %v", err)

			return nil, fmt.Errorf("device not found; failed to auto-register device: %w", err)
		}

		log.Debugf("device %s registered successfully, retrying sync (PATCH)", result.UUID)

		// Retry PATCH without discovered field (updates don't change discovered)
		if err := s.doPatchRequest(httpClient, endpoint, body, authToken, ctx.TenantID); err != nil {
			log.Debugf("retry PATCH after registration failed: %v", err)

			return nil, err
		}

		log.Infof("device %s synced successfully after registration", result.UUID)

		status := "registered"
		if !created {
			status = "updated"
		}

		return &DeviceSyncResult{Status: status, UUID: result.UUID}, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, resp.Body)

		log.Debugf("PATCH request failed with status %s", resp.Status)

		return nil, fmt.Errorf("sync failed with status %s", resp.Status)
	}

	if err := verifyDeviceResponse(resp, endpoint, result.UUID); err != nil {
		return nil, err
	}

	log.Infof("device %s synced successfully (PATCH)", result.UUID)

	return &DeviceSyncResult{Status: "updated", UUID: result.UUID}, nil
}

// newHTTPClient creates an HTTP client with appropriate TLS configuration
func (s *InfoService) newHTTPClient(skipCertCheck bool, endpoint string) *http.Client {
	client := &http.Client{Timeout: httpRequestTimeout}

	if strings.HasPrefix(strings.ToLower(endpoint), "https://") && skipCertCheck {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: skipCertCheck},
		}
	}

	return client
}

// getAuthToken retrieves or generates an authentication token
func (s *InfoService) getAuthToken(endpoint string, auth *ServerAuthFlags, skipCertCheck bool) (string, error) {
	if auth == nil {
		return "", nil
	}

	token := strings.TrimSpace(auth.AuthToken)
	if token != "" || auth.AuthUsername == "" || auth.AuthPassword == "" {
		return token, nil
	}

	parsed, err := neturl.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint url: %w", err)
	}

	base := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

	token, err = profile.Authenticate(base, auth.AuthUsername, auth.AuthPassword, auth.AuthEndpoint, skipCertCheck, httpRequestTimeout)
	if err != nil {
		return "", err
	}

	return token, nil
}

// verifyDeviceResponse checks that a 2xx sync reply is the device record and not
// another page served at that URL, such as a web UI answering every unknown path.
// An empty body is accepted; a body must be a JSON object (not null), and its guid, when
// present, must match the device being synced.
func verifyDeviceResponse(resp *http.Response, endpoint, guid string) error {
	// Read one byte past the cap so an oversized reply is rejected, not checked by its prefix.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceResponseBytes+1))
	if err != nil {
		return fmt.Errorf("failed to read sync response: %w", err)
	}

	if len(body) > maxDeviceResponseBytes {
		return fmt.Errorf("sync failed: response from %s is too large to be a device record", endpoint)
	}

	if strings.TrimSpace(string(body)) == "" {
		return nil
	}

	var record *struct {
		GUID string `json:"guid"`
	}

	if err := json.Unmarshal(body, &record); err != nil || record == nil {
		return fmt.Errorf("sync failed: %s did not return a device record (Content-Type %q); "+
			"check that the URL is the devices API, for example https://<server>/api/v1/devices",
			endpoint, resp.Header.Get("Content-Type"))
	}

	if record.GUID != "" && guid != "" && !strings.EqualFold(record.GUID, guid) {
		return fmt.Errorf("sync failed: server returned device %s, expected %s", record.GUID, guid)
	}

	return nil
}

// guidFromPayload returns the guid field of a JSON sync payload, or "" if absent.
func guidFromPayload(body []byte) string {
	var payload struct {
		GUID string `json:"guid"`
	}

	_ = json.Unmarshal(body, &payload)

	return payload.GUID
}

// isHTTPSuccess checks if the response status code indicates success (2xx)
func isHTTPSuccess(statusCode int) bool {
	return statusCode >= 200 && statusCode < 300
}

// doPatchRequest performs a PATCH request with the given body and auth token
func (s *InfoService) doPatchRequest(client *http.Client, endpoint string, body []byte, authToken, tenantID string) error {
	log.Debugf("updating device info (PATCH) to %s", endpoint)

	resp, err := device.DoJSONRequest(context.Background(), client, http.MethodPatch, endpoint, authToken, tenantID, body)
	if err != nil {
		log.Debugf("PATCH request failed: %v", err)

		return err
	}
	defer resp.Body.Close()

	if !isHTTPSuccess(resp.StatusCode) {
		_, _ = io.Copy(io.Discard, resp.Body)

		log.Debugf("PATCH failed with status %s", resp.Status)

		return fmt.Errorf("sync failed with status %s", resp.Status)
	}

	if err := verifyDeviceResponse(resp, endpoint, guidFromPayload(body)); err != nil {
		return err
	}

	log.Debugf("device info updated successfully (HTTP %d)", resp.StatusCode)

	return nil
}

// createDevice sends a minimal POST to register the device before retrying PATCH sync.
// The discovered parameter indicates if this is an auto-discovered device (true) or explicitly provisioned (false).
// syncedAt is the sync timestamp, reused so the created record matches the retried PATCH.
func (s *InfoService) createDevice(client *http.Client, endpoint string, result *InfoResult, authToken, tenantID string, discovered *bool, syncedAt time.Time) (bool, error) {
	body, hostname, err := s.buildDeviceCreatePayload(result, discovered, syncedAt)
	if err != nil {
		return false, err
	}

	log.Debugf("registering device %s with hostname %s", result.UUID, hostname)

	resp, err := device.DoJSONRequest(context.Background(), client, http.MethodPost, endpoint, authToken, tenantID, body)
	if err != nil {
		log.Debugf("device registration (POST) request failed: %v", err)

		return false, err
	}
	defer resp.Body.Close()

	return s.handleDeviceCreateResponse(resp, endpoint, result.UUID)
}

// buildDeviceCreatePayload constructs the minimal JSON payload for device registration.
// syncedAt stamps firstDiscovered and lastSynced so the new record agrees with the retried PATCH.
func (s *InfoService) buildDeviceCreatePayload(result *InfoResult, discovered *bool, syncedAt time.Time) ([]byte, string, error) {
	hostname := s.getCreateHostname(result)

	type deviceInfoCreate struct {
		Discovered      *bool      `json:"discovered,omitempty"`
		FirstDiscovered *time.Time `json:"firstDiscovered,omitempty"`
		LastSynced      *time.Time `json:"lastSynced,omitempty"`
		IsElevated      *bool      `json:"isElevated,omitempty"`
		HECIAvailable   *bool      `json:"heciAvailable,omitempty"`
	}

	createPayload := struct {
		GUID       string            `json:"guid"`
		Hostname   string            `json:"hostname"`
		DeviceInfo *deviceInfoCreate `json:"deviceInfo,omitempty"`
	}{
		GUID:     result.UUID,
		Hostname: hostname,
	}

	elevated := isElevated()
	heci := s.heciAvailable

	if result != nil && result.HECIAvailable != nil {
		heci = *result.HECIAvailable
	}

	createPayload.DeviceInfo = &deviceInfoCreate{
		IsElevated:    &elevated,
		HECIAvailable: &heci,
	}

	if discovered != nil {
		// lastSynced advances on every sync; firstDiscovered is only stamped for a
		// genuine discovery (discovered=true) and is immutable thereafter.
		createPayload.DeviceInfo.Discovered = discovered

		createPayload.DeviceInfo.LastSynced = &syncedAt
		if *discovered {
			createPayload.DeviceInfo.FirstDiscovered = &syncedAt
		}
	}

	body, err := json.Marshal(createPayload)
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal create payload: %w", err)
	}

	return body, hostname, nil
}

// handleDeviceCreateResponse interprets the HTTP response from device creation POST.
func (s *InfoService) handleDeviceCreateResponse(resp *http.Response, endpoint, guid string) (bool, error) {
	if resp.StatusCode == http.StatusConflict {
		log.Debugf("device %s already exists (HTTP 409), will proceed with update", guid)
		// Device was created concurrently; proceed with retry PATCH.
		return false, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, resp.Body)

		log.Debugf("device registration failed with status %s", resp.Status)

		return false, fmt.Errorf("device creation failed with status %s", resp.Status)
	}

	if err := verifyDeviceResponse(resp, endpoint, guid); err != nil {
		return false, err
	}

	log.Debugf("device %s registered successfully (HTTP %d)", guid, resp.StatusCode)

	return true, nil
}

// getCreateHostname returns a hostname for device registration.
// Prefer AMT/OS IP from adapters, then OS-level IP (from utils), then OS hostname.
// This ensures non-vPro systems (where AMT LAN IP is 0.0.0.0) still get an IP rather than a bare hostname.
func (s *InfoService) getCreateHostname(result *InfoResult) string {
	if ip := bestIPAddress(result); ip != "" && ip != zeroIP && ip != notFoundIP {
		return ip
	}

	// For non-vPro or non-activated systems, fall back to the OS-level IP address.
	if ip := strings.TrimSpace(utils.GetOSIPAddress()); ip != "" && ip != zeroIP && ip != notFoundIP {
		return ip
	}

	return s.getHostname(result)
}

// getHostname returns a hostname for device registration, falling back to OS hostname then "unknown".
func (s *InfoService) getHostname(result *InfoResult) string {
	hostname := strings.TrimSpace(result.HostnameOS)
	if hostname != "" {
		return hostname
	}

	if h, err := os.Hostname(); err == nil {
		hostname = strings.TrimSpace(h)
		if hostname != "" {
			return hostname
		}
	}

	return statusUnknown
}

// BuildDevicesEndpoint constructs the devices API endpoint URL
func BuildDevicesEndpoint(devicesEndpoint, consoleBaseURL string) string {
	endpoint := strings.TrimSpace(devicesEndpoint)
	if endpoint == "" {
		endpoint = strings.TrimRight(consoleBaseURL, "/") + "/api/v1/devices"
	}

	return strings.TrimRight(endpoint, "/")
}

// SyncDeviceInfoHelper is a shared helper for post-lifecycle device sync
func SyncDeviceInfoHelper(ctx *Context, baseCmd *AMTBaseCmd, wsman interfaces.WSMANer, endpoint, token, guid string,
	opts ...InfoServiceOption,
) error {
	log.Debug("Starting device info collection for sync")

	infoCmd := &AmtInfoCmd{
		AMTBaseCmd:   AMTBaseCmd{HECIAvailable: baseCmd.HECIAvailable},
		Ver:          true,
		Bld:          true,
		Sku:          true,
		UUID:         true,
		SerialNumber: true,
		UPID:         true,
		Mode:         true,
		Lan:          true,
		DNS:          true,
		Cert:         true,
	}

	log.Debug("Initializing info service for sync")

	serviceOpts := append([]InfoServiceOption{
		WithLocalTLSEnforced(baseCmd.LocalTLSEnforced),
		WithSkipAMTCertCheck(ctx.SkipAMTCertCheck),
		WithHECIAvailable(baseCmd.HECIAvailable),
		WithWSMANClient(wsman),
	}, opts...)

	service := NewInfoService(ctx.AMTCommand, serviceOpts...)

	log.Debug("Collecting AMT device information")

	result, err := service.GetAMTInfo(infoCmd)
	if err != nil {
		return fmt.Errorf("sync data collection failed: %w", err)
	}

	log.Debug("AMT device information collected successfully")

	if guid != "" {
		result.UUID = guid
	}

	auth := &ServerAuthFlags{
		AuthToken:    token,
		AuthUsername: ctx.AuthUsername,
		AuthPassword: ctx.AuthPassword,
		AuthEndpoint: ctx.AuthEndpoint,
	}

	// Activation/deactivation syncs mark devices as explicitly provisioned (not discovered)
	explicitlyProvisioned := false

	return service.SyncDeviceInfo(ctx, result, endpoint, auth, &explicitlyProvisioned)
}

// populateDiscoveryFields fills additional device discovery fields into the sync payload.
func (s *InfoService) populateDiscoveryFields(info *syncDeviceInfo, result *InfoResult) {
	log.Debug("Starting discovery fields population")

	elevated := isElevated()
	info.IsElevated = &elevated

	if result != nil && result.HECIAvailable != nil {
		info.HECIAvailable = result.HECIAvailable
	} else {
		heci := s.heciAvailable
		info.HECIAvailable = &heci
	}

	// UPID
	if result.UPID != nil {
		info.UPID = &syncUPIDInfo{
			CSMEId:            formatHex(result.UPID.HWSerialNum),
			OEMId:             result.UPID.OEMID(),
			OEMPlatformIdType: interpretPlatformIDType(result.UPID.PlatformIdType),
		}

		log.Debug("Collected UPID information")
	}

	// AMT enabled in BIOS: use OperationalState if available, otherwise infer from HECI availability
	if result.OperationalState != "" {
		enabled := result.OperationalState == statusEnabled
		info.AMTEnabledInBIOS = &enabled
	} else if s.heciAvailable {
		enabled := true
		info.AMTEnabledInBIOS = &enabled
	}

	// ME Interface (driver) version
	log.Debug("Collecting ME interface version")

	info.MEInterfaceVersion = utils.GetMEIDriverVersion()
	log.Debugf("Collected ME interface version: %q", info.MEInterfaceVersion)

	// DHCP from wired adapter
	if result.WiredAdapter != nil {
		info.DHCPEnabled = &result.WiredAdapter.DHCPEnabled
	}

	info.MENetwork = buildSyncMENetwork(result)
	log.Debugf("Collected ME network information: %+v", info.MENetwork)

	// Certificate hashes (extract hash strings)
	if result.CertificateHashes != nil {
		log.Debug("Extracting certificate hashes")

		hashes := make([]string, 0, len(result.CertificateHashes))

		for _, entry := range result.CertificateHashes {
			if entry.Hash != "" {
				hashes = append(hashes, entry.Hash)
			}
		}

		if len(hashes) > 0 {
			info.CertHashes = hashes
			log.Debugf("Collected %d certificate hashes", len(hashes))
		}
	}

	// LMS version — only attempt if LMS is detected as installed
	if info.LMSInstalled {
		log.Debug("Collecting LMS version")

		if s.heciAvailable {
			if lmsVer, err := s.amtCommand.GetVersionDataFromME("LMS", 30*time.Second); err == nil && lmsVer != "" {
				info.LMSVersion = lmsVer
				log.Debugf("LMS version from HECI: %q", lmsVer)
			}
		}

		if info.LMSVersion == "" {
			log.Debug("Querying LMS version from package manager")

			info.LMSVersion = utils.GetLMSVersion()
			if info.LMSVersion != "" {
				log.Debugf("LMS version from package manager: %q", info.LMSVersion)
			}
		}
	}

	// TLS mode (requires WSMan)
	if s.wsman != nil {
		log.Debug("Querying TLS mode from WSMAN")

		info.TLSMode = s.getTLSModeFromWSMAN()
		if info.TLSMode != "" {
			log.Debugf("TLS mode: %q", info.TLSMode)
		}
	}

	// IEEE 802.1x (requires WSMan)
	if s.wsman != nil {
		log.Debug("Querying IEEE 802.1x settings from WSMAN")

		info.IEEE8021xEnabled = s.getIEEE8021xEnabled()
		if info.IEEE8021xEnabled != nil {
			log.Debugf("IEEE 802.1x enabled: %v", *info.IEEE8021xEnabled)
		}
	}

	// OS-level info
	log.Debug("Collecting OS-level discovery information")

	osInfo := utils.GetOSInfo()
	info.OSName = osInfo.Name

	if strings.TrimSpace(info.OSName) == "" {
		info.OSName = runtime.GOOS
	}

	info.OSVersion = osInfo.Version
	info.OSDistro = osInfo.Distro
	info.OSDNSSuffix = result.DNSSuffixOS
	info.CPUModel = utils.GetCPUModel()
	info.OSIPAddress = utils.GetOSIPAddress()
	info.EthernetAdapterCount = utils.GetEthernetAdapterCount()
	info.MonitorConnected = utils.DetectMonitorConnected()

	osNetwork := utils.GetOSNetworkAdapters()
	if len(osNetwork.Wired) > 0 || osNetwork.Wireless != nil {
		info.OSNetwork = &osNetwork
	}

	log.Debugf("Collected OS network information: %+v", info.OSNetwork)

	platformAdapters := utils.GetPlatformAdapters()
	if len(platformAdapters.Wired) > 0 || len(platformAdapters.Wireless) > 0 {
		info.PlatformAdapters = &platformAdapters
	}

	log.Debugf("Collected platform adapter information: %+v", info.PlatformAdapters)

	monitorConnected := statusUnknown
	if info.MonitorConnected != nil {
		monitorConnected = strconv.FormatBool(*info.MonitorConnected)
	}

	log.Debugf(
		"Collected OS-level discovery information: os_name=%q os_version=%q os_distro=%q cpu_model=%q os_ip=%q ethernet_adapter_count=%d monitor_connected=%s",
		info.OSName,
		info.OSVersion,
		info.OSDistro,
		info.CPUModel,
		info.OSIPAddress,
		info.EthernetAdapterCount,
		monitorConnected,
	)
}

func buildSyncMENetwork(result *InfoResult) *syncMENetwork {
	network := &syncMENetwork{}
	if result.WiredAdapter != nil {
		network.Wired = buildSyncMEInterface(result.WiredAdapter)
	}

	if result.WirelessAdapter != nil {
		network.Wireless = buildSyncMEInterface(result.WirelessAdapter)
	}

	if network.Wired == nil && network.Wireless == nil {
		return nil
	}

	return network
}

func buildSyncMEInterface(adapter *amt.InterfaceSettings) *syncMEInterface {
	if adapter == nil {
		return nil
	}

	dhcpEnabled := adapter.DHCPEnabled

	return &syncMEInterface{
		IPAddress:   strings.TrimSpace(adapter.IPAddress),
		DHCPEnabled: &dhcpEnabled,
		DHCPMode:    strings.TrimSpace(adapter.DHCPMode),
		LinkStatus:  strings.TrimSpace(adapter.LinkStatus),
		MACAddress:  strings.TrimSpace(adapter.MACAddress),
	}
}

// getTLSModeFromWSMAN queries AMT TLS settings via WSMan and returns the mode string.
func (s *InfoService) getTLSModeFromWSMAN() string {
	s.tlsModeRead = false

	enumerateRsp, err := s.wsman.EnumerateTLSSettingData()
	if err != nil {
		if s.wsmanStatus != "" {
			s.recordPostWSMANFailure(err)
		}

		log.Debug("Failed to enumerate TLS settings: ", err)

		return ""
	}

	pullRsp, err := s.wsman.PullTLSSettingData(enumerateRsp.Body.EnumerateResponse.EnumerationContext)
	if err != nil {
		if s.wsmanStatus != "" {
			s.recordPostWSMANFailure(err)
		}

		log.Debug("Failed to pull TLS settings: ", err)

		return ""
	}

	// Use the remote TLS instance to determine the effective mode
	for _, item := range pullRsp.Body.PullResponse.SettingDataItems {
		if strings.HasSuffix(item.InstanceID, "AMT 802.3 TLS Settings") {
			s.tlsModeRead = true

			return determineTLSMode(item.MutualAuthentication, item.Enabled, item.AcceptNonSecureConnections)
		}
	}

	return ""
}

// determineTLSMode converts TLS setting flags to a mode string.
func determineTLSMode(mutualAuth, enabled, allowNonTLS bool) string {
	switch {
	case enabled && !allowNonTLS && !mutualAuth:
		return "Server"
	case enabled && allowNonTLS && !mutualAuth:
		return "ServerAndNonTLS"
	case enabled && !allowNonTLS && mutualAuth:
		return "Mutual"
	case enabled && allowNonTLS && mutualAuth:
		return "MutualAndNonTLS"
	case !enabled:
		return "None"
	default:
		return "Unknown"
	}
}

// getIEEE8021xEnabled queries whether 802.1x is enabled on the wired port.
func (s *InfoService) getIEEE8021xEnabled() *bool {
	resp, err := s.wsman.GetIPSIEEE8021xSettings()
	if err != nil {
		log.Debug("Failed to get IEEE 802.1x settings: ", err)

		return nil
	}

	// Enabled(2), Disabled(3), Enabled without certificates(6)
	enabled := resp.Body.IEEE8021xSettingsResponse.Enabled != 3

	return &enabled
}

// formatHex converts a byte slice to an uppercase hex string.
func formatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}

	return fmt.Sprintf("%X", b)
}

// interpretPlatformIDType maps the UPID platform ID type enum to a human-readable string.
func interpretPlatformIDType(t uint32) string {
	switch t {
	case 0:
		return "Not Set (0)"
	case 1:
		return "Binary (1)"
	case 2:
		return "Printable String (2)"
	default:
		return fmt.Sprintf("Unknown (%d)", t)
	}
}

// bestIPAddress chooses a reasonable IP address for reporting
func bestIPAddress(res *InfoResult) string {
	// Prefer OS IP from wired
	if res.WiredAdapter != nil {
		if ip := strings.TrimSpace(res.WiredAdapter.OsIPAddress); ip != "" && ip != zeroIP && ip != notFoundIP {
			return ip
		}

		if ip := strings.TrimSpace(res.WiredAdapter.IPAddress); ip != "" && ip != zeroIP && ip != notFoundIP {
			return ip
		}
	}

	if res.WirelessAdapter != nil {
		if ip := strings.TrimSpace(res.WirelessAdapter.OsIPAddress); ip != "" && ip != zeroIP && ip != notFoundIP {
			return ip
		}

		if ip := strings.TrimSpace(res.WirelessAdapter.IPAddress); ip != "" && ip != zeroIP && ip != notFoundIP {
			return ip
		}
	}

	return zeroIP
}

// joinURL safely concatenates base URL and path
// (previously had joinURL helper; no longer needed as endpoints are provided in full)

// GetAMTInfo retrieves AMT information based on the command flags.
func (s *InfoService) GetAMTInfo(cmd *AmtInfoCmd) (*InfoResult, error) {
	return s.GetInfoSnapshot(cmd, false).Info, nil
}

// GetInfoSnapshot collects the same AMT fields used by amtinfo and status.
// TLSMode is read only when requested and a WSMAN client is available.
func (s *InfoService) GetInfoSnapshot(cmd *AmtInfoCmd, includeTLS bool) *InfoSnapshot {
	snapshot := &InfoSnapshot{}

	controlMode := -1
	if s.cachedControlMode != nil {
		controlMode = *s.cachedControlMode
	}

	if includeTLS && s.heciAvailable && (controlMode == 1 || controlMode == 2) {
		snapshot.PostActivation = &PostActivationSnapshot{}
		snapshot.WSMANPreflightFailed = !s.preflightStatusWSMAN(controlMode)
	}

	info, reads := s.collectAMTInfo(cmd, snapshot.PostActivation != nil)
	snapshot.Info = info
	snapshot.AMTDNSSuffixRead = reads.amtDNSSuffix
	snapshot.OSDNSSuffixRead = reads.osDNSSuffix
	snapshot.ProvisioningStateRead = reads.provisioningState
	snapshot.OperationalStateRead = reads.operationalState
	snapshot.OperationalStateSupported = reads.operationalStateSupported

	if includeTLS && s.wsman != nil && !s.wsmanBlocked {
		snapshot.TLSMode = s.getTLSModeFromWSMAN()
	}

	if snapshot.PostActivation != nil {
		snapshot.PostActivation.MonitorConnected = utils.DetectMonitorConnected()

		snapshot.PostActivation.TLSModeRead = s.tlsModeRead
		if s.wsman != nil && !s.wsmanBlocked {
			connectionMode := ""
			if info.RAS != nil {
				connectionMode = info.RAS.NetworkStatus
			}

			kvmSupported := !strings.Contains(info.Features, "Intel Standard Manageability")
			s.collectPostActivationSnapshot(snapshot.PostActivation, connectionMode, snapshot.TLSMode, kvmSupported)
		}

		snapshot.PostActivation.WSMANStatus = s.wsmanStatus
		snapshot.PostActivation.WSMANMessage = s.wsmanMessage
	}

	return snapshot
}

func (s *InfoService) preflightStatusWSMAN(controlMode int) bool {
	if err := s.ensureWSMANClient(controlMode); err != nil {
		s.failWSMANPreflight(err)

		return false
	}

	if s.wsman == nil {
		s.failWSMANPreflight(errors.New("WSMAN client is unavailable"))

		return false
	}

	if _, err := s.wsman.GetGeneralSettings(); err != nil {
		s.failWSMANPreflight(err)

		return false
	}

	s.wsmanStatus = WSMANStatusAvailable
	s.wsmanMessage = "Authenticated WSMAN request succeeded"

	return true
}

func (s *InfoService) failWSMANPreflight(err error) {
	s.wsmanFailed(err)
	s.wsmanStatus = WSMANStatusUnavailable
	s.wsmanMessage = preflightWSMANFailureMessage(err)
	s.wsmanBlocked = true
	s.releaseWSMANClient()
}

func preflightWSMANFailureMessage(err error) string {
	message := "WSMAN unavailable"
	if err != nil {
		message += ": " + err.Error()
	}

	var certErr *tls.CertificateVerificationError
	if err != nil && errors.As(err, &certErr) {
		message += "; " + wsmanUnavailableReason(err)
	}

	return message + "; check the AMT admin password (--password) and that LMS is running"
}

func (s *InfoService) recordPostWSMANFailure(err error) bool {
	s.wsmanStatus = WSMANStatusUnavailable
	s.wsmanMessage = classifyStatusWSMANFailure(err)
	s.wsmanBlocked = true

	return true
}

func (s *InfoService) releaseWSMANClient() {
	if s.ownsWSMANClient {
		s.CloseOwnedWSMANClient()

		return
	}

	// Injected clients remain caller-owned; failed preflights clear the service reference.
	s.wsman = nil
}

func classifyStatusWSMANFailure(err error) string {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "WSMAN unavailable (" + wsmanUnavailableReason(err) + ")"
	}

	var soapErr *amterror.AMTError
	if errors.As(err, &soapErr) {
		return "AMT returned a WSMAN SOAP fault: " + soapErr.Message
	}

	var urlErr *neturl.Error
	if errors.As(err, &urlErr) {
		return "WSMAN connection/TLS request failed: " + urlErr.Err.Error()
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return "WSMAN connection/TLS request failed: " + netErr.Error()
	}

	return "WSMAN request failed: " + err.Error()
}

func (s *InfoService) collectPostActivationSnapshot(snapshot *PostActivationSnapshot, connectionMode, tlsMode string, kvmSupported bool) {
	if s.wsman == nil || s.wsmanBlocked {
		return
	}

	if kvmSupported {
		kvmResponse, err := s.wsman.GetKVMRedirectionSAP()
		if err != nil {
			if s.recordPostWSMANFailure(err) {
				return
			}
		} else {
			snapshot.KVMRead = true
			snapshot.KVMEnabledState = int(kvmResponse.Body.GetResponse.EnabledState)

			switch int(kvmResponse.Body.GetResponse.EnabledState) {
			case int(cimkvm.EnabledStateEnabled):
				snapshot.KVMState = "enabled"
			case int(cimkvm.EnabledStateDisabled):
				snapshot.KVMState = "disabled"
			case int(cimkvm.EnabledStateEnabledButOffline):
				snapshot.KVMState = "enabled but offline"
			default:
				snapshot.KVMState = "unknown"
			}
		}
	}

	redirectionResponse, err := s.wsman.GetRedirectionService()
	if err != nil {
		if s.recordPostWSMANFailure(err) {
			return
		}
	} else {
		snapshot.RedirectionRead = true
		settings := redirectionResponse.Body.GetAndPutResponse
		snapshot.RedirectionState = strconv.Itoa(int(settings.EnabledState))
		snapshot.RedirectionListenerEnabled = settings.ListenerEnabled
	}

	optInResponse, err := s.wsman.GetIpsOptInService()
	if err != nil {
		if s.recordPostWSMANFailure(err) {
			return
		}
	} else {
		snapshot.UserConsentRead = true
		snapshot.UserConsent = ipsoptin.OptInRequired(optInResponse.Body.GetAndPutResponse.OptInRequired).String()
	}

	if strings.EqualFold(strings.TrimSpace(connectionMode), "outside enterprise (CIRA)") {
		s.getMPSInfoFromWSMAN()

		if s.wsmanBlocked || s.wsman == nil {
			return
		}

		policies, policyErr := s.wsman.GetRemoteAccessPolicies()
		if policyErr != nil && s.recordPostWSMANFailure(policyErr) {
			return
		}

		if s.mpsRead && s.mpsErr == nil && policyErr == nil {
			snapshot.CIRAConfigRead = true
			snapshot.CIRAConfigured = s.mpsCount > 0 && len(policies) > 0
		}
	}

	if strings.EqualFold(strings.TrimSpace(tlsMode), "Mutual") || strings.EqualFold(strings.TrimSpace(tlsMode), "MutualAndNonTLS") {
		certificates, err := s.wsman.GetPublicKeyCerts()
		if err != nil {
			if s.recordPostWSMANFailure(err) {
				return
			}
		} else {
			snapshot.TrustedRootInventoryRead = true

			for _, certificate := range certificates {
				if certificate.TrustedRootCertificate {
					snapshot.TrustedRootCount++
				}
			}
		}
	}
}

type infoSnapshotReads struct {
	amtDNSSuffix              bool
	osDNSSuffix               bool
	provisioningState         bool
	operationalState          bool
	operationalStateSupported *bool
}

func (s *InfoService) collectAMTInfo(cmd *AmtInfoCmd, postActivation bool) (*InfoResult, infoSnapshotReads) {
	result := &InfoResult{}
	reads := infoSnapshotReads{}
	showAll := cmd.All || cmd.HasNoFlagsSet()

	// Track control mode for reuse across multiple operations
	controlMode := -1 // -1 indicates not checked yet
	if s.cachedControlMode != nil {
		controlMode = *s.cachedControlMode
	}

	var controlModeErr error

	// Surface HECI availability in JSON output
	heciFlag := s.heciAvailable
	result.HECIAvailable = &heciFlag

	// Get AMT version information (requires HECI)
	if showAll || cmd.Ver {
		if s.heciAvailable {
			version, err := s.amtCommand.GetVersionDataFromME("AMT", 2*time.Minute)
			if err != nil {
				log.Error("Failed to get AMT version: ", err)
			} else {
				result.AMT = version
			}
		}
	}

	// Get build number (requires HECI)
	if showAll || cmd.Bld {
		if s.heciAvailable {
			build, err := s.amtCommand.GetVersionDataFromME("Build Number", 2*time.Minute)
			if err != nil {
				log.Error("Failed to get build number: ", err)
			} else {
				result.BuildNumber = build
			}
		}
	}

	// Get SKU (requires HECI)
	if showAll || cmd.Sku {
		if s.heciAvailable {
			sku, err := s.amtCommand.GetVersionDataFromME("Sku", 2*time.Minute)
			if err != nil {
				log.Error("Failed to get SKU: ", err)
			} else {
				result.SKU = sku
			}
		}
	}

	// Decode AMT features if we have both version and SKU and both flags are set
	if (showAll || (cmd.Ver && cmd.Sku)) && result.AMT != "" && result.SKU != "" {
		result.Features = strings.TrimSpace(utils.DecodeAMTFeatures(result.AMT, result.SKU))
	}

	// Get UUID (requires HECI; falls back to SMBIOS for non-vPro devices)
	if showAll || cmd.UUID {
		if s.heciAvailable {
			uuid, err := s.amtCommand.GetUUID()
			if err != nil {
				log.Error("Failed to get UUID: ", err)
			} else {
				result.UUID = uuid
			}
		}

		// SMBIOS fallback when HECI is unavailable or failed
		if result.UUID == "" {
			uuid, err := getSMBIOSSystemUUID()
			if err != nil {
				warning := fmt.Sprintf("SMBIOS UUID not available: %v", err)
				result.Warnings = append(result.Warnings, warning)

				if !s.deferWarnings {
					log.Warn(warning)
				}
			} else {
				result.UUID = uuid
			}
		}
	}

	// Get UPID (Intel Unique Platform ID) — uses its own HECI client, handles errors internally
	if showAll || cmd.UPID {
		upidData, err := s.amtCommand.GetUPID()
		if err != nil {
			log.Trace("Failed to get UPID: ", err)
		} else if upidData != nil {
			result.UPID = upidData
		}
	}

	// Get control mode (requires HECI)
	if showAll || cmd.Mode {
		if s.heciAvailable {
			// Use cached control mode if already retrieved, otherwise get it
			if controlMode == -1 {
				controlMode, controlModeErr = s.amtCommand.GetControlMode()
			}

			if controlModeErr != nil {
				log.Error("Failed to get control mode: ", controlModeErr)
			} else {
				result.ControlMode = utils.InterpretControlMode(controlMode)
			}
		}
	}

	// Get provisioning state (requires HECI)
	if showAll || cmd.ProvState {
		if s.heciAvailable {
			provState, err := s.amtCommand.GetProvisioningState()
			if err != nil {
				log.Error("Failed to get provisioning state: ", err)
			} else {
				reads.provisioningState = true
				result.ProvisioningState = utils.InterpretProvisioningState(provState)
			}
		}
	}

	// Get operational state (requires HECI, for AMT versions > 11)
	if showAll || cmd.OpState {
		if s.heciAvailable {
			// We need AMT version to check if we can get operational state
			if result.AMT == "" {
				version, err := s.amtCommand.GetVersionDataFromME("AMT", 2*time.Minute)
				if err == nil {
					result.AMT = version
				}
			}

			if result.AMT != "" {
				majorVersion, err := s.getMajorVersion(result.AMT)
				if err == nil && majorVersion > 11 {
					opState, err := s.amtCommand.GetChangeEnabled()
					if err == nil {
						supported := opState.IsNewInterfaceVersion()
						reads.operationalStateSupported = &supported

						if supported {
							reads.operationalState = true

							if opState.IsAMTEnabled() {
								result.OperationalState = statusEnabled
							} else {
								result.OperationalState = statusDisabled
							}
						}
					}
				} else if err == nil {
					log.Debug("OpState will not work on AMT versions 11 and below.")
				}
			}
		}
	}

	// Get Intel TEP status (requires HECI; CSME 18 and later)
	if showAll || cmd.TEP {
		s.addTEPInfo(result, cmd, showAll)
	}

	// Get DNS information
	if showAll || cmd.DNS {
		// AMT DNS suffix (requires HECI)
		if s.heciAvailable {
			dnsSuffix, err := s.amtCommand.GetDNSSuffix()

			reads.amtDNSSuffix = err == nil
			if err == nil {
				result.DNSSuffix = dnsSuffix
			}
		}

		// OS DNS suffix (no admin required)
		osDnsSuffix, err := s.amtCommand.GetOSDNSSuffix()

		reads.osDNSSuffix = err == nil
		if err == nil {
			result.DNSSuffixOS = osDnsSuffix
		}
	}

	// OEM serial number is independent of HECI and optional.
	if showAll || cmd.SerialNumber {
		serial, err := getSystemSerialNumber()
		if err != nil || serial == "" {
			log.Debug("System serial number not available: ", err)

			result.serialUnavailable = serialUnavailableReason(err)
		} else {
			result.SerialNumber = serial
		}
	}

	// Get hostname from OS (no admin required)
	if showAll || cmd.Hostname {
		hostname, err := os.Hostname()
		if err == nil {
			result.HostnameOS = hostname
		}
	}

	// Ensure WSMAN client is set up once for any operations that need it (RAS, UserCert, Proxy, IPv6)
	if s.heciAvailable && (showAll || cmd.Ras || cmd.UserCert || cmd.Proxy || cmd.IPv6) {
		if controlMode == -1 {
			controlMode, controlModeErr = s.amtCommand.GetControlMode()
		}

		if controlModeErr == nil {
			if err := s.ensureWSMANClient(controlMode); err != nil {
				log.Debug("WSMAN client setup failed, WSMAN features unavailable: ", err)
			}
		}
	}

	// Get RAS (Remote Access Status) (requires HECI)
	if showAll || cmd.Ras {
		if s.heciAvailable {
			ras, err := s.amtCommand.GetRemoteAccessConnectionStatus()
			if err == nil {
				shouldReadMPS := !postActivation || strings.EqualFold(strings.TrimSpace(ras.NetworkStatus), "outside enterprise (CIRA)")
				if shouldReadMPS {
					mpsHostname, mpsPort, wsmanErr := s.getMPSInfoFromWSMAN()
					if wsmanErr != nil {
						log.Debug("Failed to get MPS info from WSMAN, will use HECI: ", wsmanErr)
					} else {
						ras.MPSHostname = mpsHostname
						ras.MPSPort = mpsPort
					}
				}

				result.RAS = &ras
			}
		}
	}

	// Get LAN interface settings (requires HECI)
	if showAll || cmd.Lan {
		if s.heciAvailable {
			wired, err := s.amtCommand.GetLANInterfaceSettings(false)
			if err == nil {
				wired.OsIPAddress = s.getOSIPAddress(wired.MACAddress)
				result.WiredAdapter = &wired
			}

			wireless, err := s.amtCommand.GetLANInterfaceSettings(true)
			if err == nil {
				wireless.OsIPAddress = s.getOSIPAddress(wireless.MACAddress)
				result.WirelessAdapter = &wireless
			}
		}
	}

	// Get certificate hashes (requires HECI)
	if cmd.Cert || cmd.All {
		if s.heciAvailable {
			certResult, err := s.amtCommand.GetCertificateHashes()
			if err == nil {
				result.CertificateHashes = make(map[string]amt.CertHashEntry)
				for _, cert := range certResult {
					result.CertificateHashes[cert.Name] = cert
				}
			}
		}
	}

	// Get user certificates (requires WSMAN/HECI)
	if cmd.All || cmd.UserCert {
		if s.heciAvailable {
			userCerts, err := s.getUserCertificates()
			if err != nil {
				log.Debug("Failed to get user certificates: ", err)
			} else {
				result.UserCerts = userCerts
			}
		}
	}

	// Get HTTP proxy access points (requires WSMAN/HECI)
	if showAll || cmd.Proxy {
		if s.heciAvailable {
			proxies, err := s.getProxyAccessPoints()
			if err != nil {
				log.Debug("Failed to get HTTP proxy access points: ", err)
			} else {
				result.ProxyAccessPoints = &proxies
			}
		}
	}

	// Get wired IPv6 status (requires WSMAN/HECI). A sync never sends it, so
	// it is not read then. Only an explicit --ipv6 or --all reports a failed
	// read as a WSMAN failure; the default view leaves it out silently.
	if (showAll || cmd.IPv6) && !cmd.Sync {
		if s.heciAvailable {
			status, err := s.getWiredIPv6Status(cmd.IPv6 || cmd.All)
			if err != nil {
				log.Debug("Failed to get wired IPv6 status: ", err)
			} else {
				result.WiredIPv6 = &status
			}
		}
	}

	s.addConnectionDetails(result, showAll)

	return result, reads
}

// addConnectionDetails records local TLS enforcement and, when WSMAN failed,
// the reason WSMAN-backed fields are missing, so the output can show them
// instead of logging them.
func (s *InfoService) addConnectionDetails(result *InfoResult, showAll bool) {
	// Report enforcement only when it was read; a failed read is not "not enforced".
	if s.heciAvailable && s.localTLSStatusRead && showAll {
		enforced := s.localTLSEnforced
		result.LocalTLSEnforced = &enforced
	}

	result.WSMANUnavailable = wsmanUnavailableReason(s.wsmanErr)
	result.mpsUnavailable = s.mpsReadFailed
}

// wsmanUnavailableReason returns the short reason shown next to fields that
// need WSMAN. Details are logged at debug level when the failure happens.
func wsmanUnavailableReason(err error) string {
	if err == nil {
		return ""
	}

	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "AMT cert not trusted; use --skip-amt-cert-check"
	}

	return "WSMAN request failed; run with -v for details"
}

// wsmanFailed records the first WSMAN failure and returns err unchanged.
func (s *InfoService) wsmanFailed(err error) error {
	if s.wsmanErr == nil {
		s.wsmanErr = err
	}

	return err
}

// OutputJSON outputs the result in JSON format
func (s *InfoService) OutputJSON(w io.Writer, result *InfoResult) error {
	jsonBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}

	fmt.Fprintln(w, string(jsonBytes))

	return nil
}

// Table styling
var (
	tableHeaderStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("39")).
				Align(lipgloss.Center)

	tableCellStyle = lipgloss.NewStyle().
			PaddingLeft(1).
			PaddingRight(1)

	tableBorderStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color("238"))
)

// OutputTable outputs the result as a single styled table with Category, Flag, Property, and Value columns
func (s *InfoService) OutputTable(w io.Writer, result *InfoResult, cmd *AmtInfoCmd) error {
	showAll := cmd.All || cmd.HasNoFlagsSet()

	if _, err := fmt.Fprint(w, s.renderWarnings(result, s.deferWarnings)); err != nil {
		return err
	}

	type row struct {
		category, flag, property, value string
	}

	var rows []row

	add := func(cat, flag, prop, val string) {
		rows = append(rows, row{cat, flag, prop, val})
	}

	// --- Device ---
	if (showAll || cmd.Ver) && result.AMT != "" {
		add("Device", "-r", "Version", result.AMT)
	}

	if (showAll || cmd.Bld) && result.BuildNumber != "" {
		add("Device", "-b", "Build Number", result.BuildNumber)
	}

	if (showAll || cmd.Sku) && result.SKU != "" {
		add("Device", "-s", "SKU", result.SKU)
	}

	if (showAll || (cmd.Ver && cmd.Sku)) && result.Features != "" {
		add("Device", "-r -s", "Features", result.Features)
	}

	if (showAll || cmd.UUID) && result.UUID != "" {
		add("Device", "-u", "UUID", result.UUID)
	}

	if (showAll || cmd.Mode) && result.ControlMode != "" {
		add("Device", "-m", "Control Mode", result.ControlMode)
	}

	if (showAll || cmd.ProvState) && result.ProvisioningState != "" {
		add("Device", "-p", "Provisioning State", result.ProvisioningState)
	}

	if (showAll || cmd.OpState) && result.OperationalState != "" {
		add("Device", "--operationalState", "AMT Operational State (BIOS)", result.OperationalState)
	}

	if result.LocalTLSEnforced != nil {
		add("Device", "", "TLS on Local Ports", localTLSValue(*result.LocalTLSEnforced))
	}

	if showAll || cmd.DNS {
		add("Device", "-d", "DNS Suffix", result.DNSSuffix)
		add("Device", "-d", "DNS Suffix (OS)", result.DNSSuffixOS)
	}

	if (showAll || cmd.Hostname) && result.HostnameOS != "" {
		add("Device", "--hostname", "Hostname (OS)", result.HostnameOS)
	}

	if (showAll || cmd.SerialNumber) && result.SerialNumber != "" {
		add("Device", "--serialNumber", "Serial Number", result.SerialNumber)
	} else if result.serialUnavailable != "" {
		add("Device", "--serialNumber", "Serial Number", unavailableValue(result.serialUnavailable))
	}

	// --- Remote Access ---
	if (showAll || cmd.Ras) && result.RAS != nil {
		add("Remote Access", "-a", "Network", result.RAS.NetworkStatus)
		add("Remote Access", "-a", "Remote Status", result.RAS.RemoteStatus)
		add("Remote Access", "-a", "Trigger", result.RAS.RemoteTrigger)
		add("Remote Access", "-a", "MPS Hostname", result.RAS.MPSHostname)

		if result.RAS.MPSPort > 0 {
			add("Remote Access", "-a", "MPS Port", strconv.Itoa(result.RAS.MPSPort))
		} else if result.mpsUnavailable {
			add("Remote Access", "-a", "MPS Port", unavailableValue(result.WSMANUnavailable))
		}
	}

	// --- Wired Adapter ---
	if (showAll || cmd.Lan) && result.WiredAdapter != nil && result.WiredAdapter.MACAddress != zeroMAC {
		add("Wired Adapter", "-l", "DHCP Enabled", strconv.FormatBool(result.WiredAdapter.DHCPEnabled))
		add("Wired Adapter", "-l", "DHCP Mode", result.WiredAdapter.DHCPMode)
		add("Wired Adapter", "-l", "Link Status", result.WiredAdapter.LinkStatus)
		add("Wired Adapter", "-l", "AMT IP Address", result.WiredAdapter.IPAddress)
		add("Wired Adapter", "-l", "OS IP Address", result.WiredAdapter.OsIPAddress)
		add("Wired Adapter", "-l", "MAC Address", result.WiredAdapter.MACAddress)
	}

	// --- Wired IPv6 ---
	if showAll || cmd.IPv6 {
		if result.WiredIPv6 != nil {
			add(wiredIPv6Title, "--ipv6", "IPv6", wiredIPv6StateValue(result.WiredIPv6))

			for _, a := range result.WiredIPv6.Addresses {
				add(wiredIPv6Title, "--ipv6", a.Address, wiredIPv6AddressDetail(a))
			}
		} else if (cmd.IPv6 || cmd.All) && result.WSMANUnavailable != "" {
			add(wiredIPv6Title, "--ipv6", "Unavailable", result.WSMANUnavailable)
		} else if cmd.IPv6 || cmd.All {
			add(wiredIPv6Title, "--ipv6", "Unavailable", wiredIPv6ReadFailed)
		}
	}

	// --- Wireless Adapter ---
	if (showAll || cmd.Lan) && result.WirelessAdapter != nil {
		add("Wireless Adapter", "-l", "DHCP Enabled", strconv.FormatBool(result.WirelessAdapter.DHCPEnabled))
		add("Wireless Adapter", "-l", "DHCP Mode", result.WirelessAdapter.DHCPMode)
		add("Wireless Adapter", "-l", "Link Status", result.WirelessAdapter.LinkStatus)
		add("Wireless Adapter", "-l", "AMT IP Address", result.WirelessAdapter.IPAddress)
		add("Wireless Adapter", "-l", "OS IP Address", result.WirelessAdapter.OsIPAddress)
		add("Wireless Adapter", "-l", "MAC Address", result.WirelessAdapter.MACAddress)
	}

	// --- Intel UPID ---
	if (showAll || cmd.UPID) && result.UPID != nil {
		upidStr := result.UPID.String()
		for _, line := range strings.Split(upidStr, "\n") {
			if strings.HasPrefix(line, "---") {
				continue
			}

			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				label := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])

				if label == "OEM_PLATFORM_ID_TYPE" {
					label = "Platform ID Type"
				}

				add("Intel UPID", "--upid", label, value)
			}
		}
	}

	// --- Intel TEP ---
	if (showAll || cmd.TEP) && result.TEP != nil {
		for _, r := range tepRows(result.TEP) {
			value := r.value
			if r.unavailable {
				value = unavailableValue(value)
			}

			add(tepSectionTitle, tepFlag, r.label, value)
		}
	}

	// --- Certificate Hashes ---
	if showAll || cmd.Cert {
		for name, cert := range result.CertificateHashes {
			flags := ""
			if cert.IsDefault {
				flags += "Default "
			}

			if cert.IsActive {
				flags += "Active"
			}

			info := strings.TrimSpace(flags)
			if info != "" {
				info += " | "
			}

			info += cert.Algorithm + ": " + cert.Hash

			add("Certificates", "-c", name, info)
		}
	}

	// --- User Certificates ---
	if cmd.All || cmd.UserCert {
		for name, cert := range result.UserCerts {
			flags := ""
			if cert.TrustedRootCertificate {
				flags += "TrustedRoot "
			}

			if cert.ReadOnlyCertificate {
				flags += "ReadOnly"
			}

			add("User Certs", "--userCert", name, strings.TrimSpace(flags))
		}

		// nil means the read failed; an empty map is a successful read with no certificates.
		if result.UserCerts == nil && result.WSMANUnavailable != "" {
			add("User Certs", "--userCert", "Unavailable", result.WSMANUnavailable)
		}
	}

	// --- HTTP Proxy ---
	if showAll || cmd.Proxy {
		if result.ProxyAccessPoints != nil && len(*result.ProxyAccessPoints) > 0 {
			for _, ap := range *result.ProxyAccessPoints {
				add("HTTP Proxy", "--proxy", net.JoinHostPort(ap.Address, strconv.Itoa(ap.Port)), ap.InfoFormat+" | "+ap.NetworkDnsSuffix)
			}
		} else if (cmd.Proxy || cmd.All) && result.ProxyAccessPoints != nil {
			add("HTTP Proxy", "--proxy", "None configured", "")
		} else if (cmd.Proxy || cmd.All) && result.WSMANUnavailable != "" {
			add("HTTP Proxy", "--proxy", "Unavailable", result.WSMANUnavailable)
		} else if cmd.Proxy || cmd.All {
			add("HTTP Proxy", "--proxy", "Unavailable", "Proxy configuration could not be retrieved")
		}
	}

	if len(rows) == 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, infoDimStyle.Render(infoIndent+"No matching information found."))
		fmt.Fprintln(w)

		return nil
	}

	// Collapse duplicate category and flag labels within each group,
	// and insert empty separator rows between categories.
	var tableRows [][]string

	separatorRows := map[int]bool{}
	prevCat := ""
	prevFlag := ""

	for _, r := range rows {
		cat := r.category
		flag := r.flag

		if cat == prevCat {
			if flag == prevFlag {
				flag = ""
			} else {
				prevFlag = flag
			}

			cat = ""
		} else {
			// Insert a blank separator row before each new category (except the first)
			if prevCat != "" {
				separatorRows[len(tableRows)] = true
				tableRows = append(tableRows, []string{"", "", "", ""})
			}

			prevCat = cat
			prevFlag = flag
		}

		tableRows = append(tableRows, []string{cat, flag, r.property, r.value})
	}

	flagStyle := lipgloss.NewStyle().
		PaddingLeft(1).
		PaddingRight(1).
		Foreground(lipgloss.Color("243"))

	separatorStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("238")).
		Height(0)

	t := table.New().
		Headers("Category", "Flag", "Property", "Value").
		Rows(tableRows...).
		BorderStyle(tableBorderStyle).
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == table.HeaderRow {
				return tableHeaderStyle
			}

			if separatorRows[row] {
				return separatorStyle
			}

			switch col {
			case 0:
				return tableCellStyle.Foreground(lipgloss.Color("39")).Bold(true)
			case 1:
				return flagStyle
			default:
				return tableCellStyle
			}
		})

	fmt.Fprintln(w)
	fmt.Fprintln(w, t.Render())
	fmt.Fprintln(w)

	return nil
}

func (s *InfoService) renderWarnings(result *InfoResult, includeDiagnostics bool) string {
	var b strings.Builder

	if !s.heciAvailable {
		if !isElevated() {
			b.WriteString("\n" + infoIndent + infoYellowStyle.Render(
				"Not running as administrator \u2014 AMT data unavailable",
			) + "\n")
			b.WriteString(infoIndent + infoDimStyle.Render(
				"Showing OS-level information only",
			) + "\n")
		} else {
			b.WriteString("\n" + infoIndent + infoYellowStyle.Render(
				"MEI/HECI driver not detected \u2014 AMT may not be available on this device",
			) + "\n")
		}
	}

	if includeDiagnostics {
		for _, warning := range result.Warnings {
			if b.Len() == 0 {
				b.WriteString("\n")
			}

			b.WriteString(infoIndent + infoYellowStyle.Render(warning) + "\n")
		}
	}

	return b.String()
}

// OutputText outputs the result in styled human-readable text format
func (s *InfoService) OutputText(w io.Writer, result *InfoResult, cmd *AmtInfoCmd) error {
	showAll := cmd.All || cmd.HasNoFlagsSet()

	var b strings.Builder

	b.WriteString(s.renderWarnings(result, s.deferWarnings))

	// Build unboxed sections first; they're the default output.
	deviceSec := buildDeviceSection(result, cmd, showAll, false)
	rasSec := buildRASSection(result, cmd, showAll)
	proxySec := buildProxySection(result, cmd, showAll, s.heciAvailable)
	wiredSec := buildWiredSection(result, cmd, showAll, false)
	ipv6Sec := buildWiredIPv6Section(result, cmd, showAll, s.heciAvailable)
	wirelessSec := buildWirelessSection(result, cmd, showAll, false)
	upidSec := buildUPIDSection(result, cmd, showAll)
	tepSec := buildTEPSection(result, cmd, showAll)
	userCertsSec := buildUserCertsSection(result, cmd)

	// Only use boxed two-column layout when the terminal is wide enough AND
	// both sides have content to display. Otherwise fall through to single-column.
	leftHasContent := deviceSec != "" || upidSec != "" || tepSec != "" || rasSec != "" || proxySec != ""
	rightHasContent := wiredSec != "" || ipv6Sec != "" || wirelessSec != ""

	termW := getTerminalWidth()

	// Decide layout up front. The boxed two-column path is only safe when the
	// joined outer width (2*(baseColWidth+2)+2) fits the terminal; otherwise the
	// terminal wraps each row mid-border. Compute content width first, then gate.
	var (
		useBoxed     bool
		left, right  string
		baseColWidth int
	)

	if termW >= twoColumnMinWidth && leftHasContent && rightHasContent {
		// Rebuild sections whose header differs inside a box.
		deviceBoxed := buildDeviceSection(result, cmd, showAll, true)
		wiredBoxed := buildWiredSection(result, cmd, showAll, true)
		wirelessBoxed := buildWirelessSection(result, cmd, showAll, true)

		left = strings.Trim(deviceBoxed+upidSec+tepSec+rasSec+proxySec, "\n")
		right = strings.Trim(wiredBoxed+ipv6Sec+wirelessBoxed, "\n")

		// Baseline colWidth from upper content (+2 for Padding(1, 1) horizontal).
		upperContentW := maxInt(lipgloss.Width(left), lipgloss.Width(right))
		baseColWidth = upperContentW + 2

		// Outer width of joined upper boxes: 2*(colWidth + 2 borders) + 2 gutter.
		useBoxed = 2*(baseColWidth+2)+2 <= termW
	}

	if useBoxed {
		// Attempt 2-col cert hashes. If the resulting cert box outer width
		// (2*colWidth + 6) would overflow the terminal, fall back to 1-col.
		certsTwoCol := buildCertsSection(result, cmd, showAll, true)
		certsOneCol := buildCertsSection(result, cmd, showAll, false)

		tryCertContent := strings.Trim(userCertsSec+certsTwoCol, "\n")
		certNaturalW := lipgloss.Width(tryCertContent)

		// colWidth derived so that cert box inner (colWidth*2 + 4) holds the
		// natural 2-col content + Padding(1, 1) horizontal (+2).
		// Solving: 2*colWidth + 4 >= certNaturalW + 2
		//          colWidth >= (certNaturalW - 2) / 2
		colFromCerts := (certNaturalW - 2 + 1) / 2

		colWidth := maxInt(baseColWidth, colFromCerts)

		var certContent string
		// Outer width of combined upper boxes + gutter: 2*(colWidth+2) + 2.
		if 2*(colWidth+2)+2 <= termW {
			certContent = tryCertContent
		} else {
			// Two-column hashes would overflow — fall back to one column
			// and shrink colWidth to just what upper content needs.
			colWidth = baseColWidth
			certContent = strings.Trim(userCertsSec+certsOneCol, "\n")
		}

		colHeight := maxInt(lipgloss.Height(left), lipgloss.Height(right)) + 2

		leftBox := renderTitledBox("Device Information", left, colWidth, colHeight)
		rightBox := renderTitledBox("Network Adapters", right, colWidth, colHeight)

		b.WriteString("\n")
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, leftBox, "  ", rightBox))
		b.WriteString("\n")

		if certContent != "" {
			certBox := renderTitledBox("Certificates", certContent, colWidth*2+4, 0)
			b.WriteString(certBox)
			b.WriteString("\n")
		}
	} else {
		b.WriteString(deviceSec)
		b.WriteString(rasSec)
		b.WriteString(proxySec)
		b.WriteString(wiredSec)
		b.WriteString(ipv6Sec)
		b.WriteString(wirelessSec)
		b.WriteString(upidSec)
		b.WriteString(tepSec)
		b.WriteString(userCertsSec)
		b.WriteString(buildCertsSection(result, cmd, showAll, false))
	}

	if b.Len() > 0 {
		b.WriteString("\n")
	}

	if _, err := fmt.Fprint(w, b.String()); err != nil {
		return err
	}

	return nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}

	return b
}

// getTerminalWidth returns the width of the controlling terminal in columns,
// or 0 if stdout is not a terminal (piped, redirected, or in tests).
// It is a var so tests can override it to exercise the two-column layout.
var getTerminalWidth = func() int {
	w, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return 0
	}

	return w
}

// buildDeviceSection renders the device info block. When boxed is true, the
// sub-header is omitted because the enclosing box's title serves the same role.
func buildDeviceSection(result *InfoResult, cmd *AmtInfoCmd, showAll, boxed bool) string {
	var main strings.Builder

	if (showAll || cmd.Ver) && result.AMT != "" {
		main.WriteString(renderInfoRow("Version", result.AMT))
	}

	if (showAll || cmd.Bld) && result.BuildNumber != "" {
		main.WriteString(renderInfoRow("Build Number", result.BuildNumber))
	}

	if (showAll || cmd.Sku) && result.SKU != "" {
		main.WriteString(renderInfoRow("SKU", result.SKU))
	}

	if (showAll || (cmd.Ver && cmd.Sku)) && result.Features != "" {
		main.WriteString(renderInfoRow("Features", result.Features))
	}

	if (showAll || cmd.UUID) && result.UUID != "" {
		main.WriteString(renderInfoRow("UUID", result.UUID))
	}

	if (showAll || cmd.Mode) && result.ControlMode != "" {
		main.WriteString(renderInfoRow("Control Mode", result.ControlMode))
	}

	if (showAll || cmd.ProvState) && result.ProvisioningState != "" {
		main.WriteString(renderInfoRow("Provisioning State", result.ProvisioningState))
	}

	if (showAll || cmd.OpState) && result.OperationalState != "" {
		main.WriteString(renderInfoRow("AMT Operational State (BIOS)", result.OperationalState))
	}

	if result.LocalTLSEnforced != nil {
		main.WriteString(renderInfoRow("TLS on Local Ports", localTLSValue(*result.LocalTLSEnforced)))
	}

	if showAll || cmd.DNS {
		main.WriteString(renderInfoRow("DNS Suffix", result.DNSSuffix))
		main.WriteString(renderInfoRow("DNS Suffix (OS)", result.DNSSuffixOS))
	}

	if (showAll || cmd.Hostname) && result.HostnameOS != "" {
		main.WriteString(renderInfoRow("Hostname (OS)", result.HostnameOS))
	}

	if (showAll || cmd.SerialNumber) && result.SerialNumber != "" {
		main.WriteString(renderInfoRow("Serial Number", result.SerialNumber))
	} else if result.serialUnavailable != "" {
		main.WriteString(renderUnavailableRow("Serial Number", result.serialUnavailable))
	}

	if main.Len() == 0 {
		return ""
	}

	if boxed {
		return main.String()
	}

	return renderInfoHeader("AMT Device Information") + main.String()
}

func buildRASSection(result *InfoResult, cmd *AmtInfoCmd, showAll bool) string {
	if (!showAll && !cmd.Ras) || result.RAS == nil {
		return ""
	}

	var b strings.Builder

	b.WriteString(renderInfoHeader("Remote Access"))
	b.WriteString(renderInfoRow("Network", result.RAS.NetworkStatus))
	b.WriteString(renderInfoRow("Remote Status", result.RAS.RemoteStatus))
	b.WriteString(renderInfoRow("Trigger", result.RAS.RemoteTrigger))
	b.WriteString(renderInfoRow("MPS Hostname", result.RAS.MPSHostname))

	if result.RAS.MPSPort > 0 {
		b.WriteString(renderInfoRow("MPS Port", strconv.Itoa(result.RAS.MPSPort)))
	} else if result.mpsUnavailable {
		b.WriteString(renderUnavailableRow("MPS Port", result.WSMANUnavailable))
	}

	return b.String()
}

// buildWiredSection renders the wired adapter block. When boxed is true, the
// header drops "Adapter" since the enclosing "Network Adapters" box provides that context.
func buildWiredSection(result *InfoResult, cmd *AmtInfoCmd, showAll, boxed bool) string {
	if (!showAll && !cmd.Lan) || result.WiredAdapter == nil || result.WiredAdapter.MACAddress == zeroMAC {
		return ""
	}

	header := "Wired Adapter"
	if boxed {
		header = "Wired"
	}

	var b strings.Builder

	b.WriteString(renderInfoHeader(header))
	b.WriteString(renderInfoRow("DHCP Enabled", strconv.FormatBool(result.WiredAdapter.DHCPEnabled)))
	b.WriteString(renderInfoRow("DHCP Mode", result.WiredAdapter.DHCPMode))
	b.WriteString(renderInfoRow("Link Status", result.WiredAdapter.LinkStatus))
	b.WriteString(renderInfoRow("AMT IP Address", result.WiredAdapter.IPAddress))
	b.WriteString(renderInfoRow("OS IP Address", result.WiredAdapter.OsIPAddress))
	b.WriteString(renderInfoRow("MAC Address", result.WiredAdapter.MACAddress))

	return b.String()
}

// buildWirelessSection renders the wireless adapter block. When boxed is true, the
// header drops "Adapter" since the enclosing "Network Adapters" box provides that context.
func buildWirelessSection(result *InfoResult, cmd *AmtInfoCmd, showAll, boxed bool) string {
	if (!showAll && !cmd.Lan) || result.WirelessAdapter == nil {
		return ""
	}

	header := "Wireless Adapter"
	if boxed {
		header = "Wireless"
	}

	var b strings.Builder

	b.WriteString(renderInfoHeader(header))
	b.WriteString(renderInfoRow("DHCP Enabled", strconv.FormatBool(result.WirelessAdapter.DHCPEnabled)))
	b.WriteString(renderInfoRow("DHCP Mode", result.WirelessAdapter.DHCPMode))
	b.WriteString(renderInfoRow("Link Status", result.WirelessAdapter.LinkStatus))
	b.WriteString(renderInfoRow("AMT IP Address", result.WirelessAdapter.IPAddress))
	b.WriteString(renderInfoRow("OS IP Address", result.WirelessAdapter.OsIPAddress))
	b.WriteString(renderInfoRow("MAC Address", result.WirelessAdapter.MACAddress))

	return b.String()
}

const (
	wiredIPv6Title      = "Wired IPv6"
	wiredIPv6ReadFailed = "IPv6 status could not be retrieved"
)

// buildWiredIPv6Section renders whether wired IPv6 is enabled and the
// addresses AMT holds, one row per address.
func buildWiredIPv6Section(result *InfoResult, cmd *AmtInfoCmd, showAll, heciAvailable bool) string {
	if !showAll && !cmd.IPv6 {
		return ""
	}

	if result.WiredIPv6 != nil {
		var b strings.Builder

		b.WriteString(renderInfoHeader(wiredIPv6Title))
		b.WriteString(renderInfoRow("IPv6", wiredIPv6StateValue(result.WiredIPv6)))

		for _, a := range result.WiredIPv6.Addresses {
			// Addresses can exceed the fixed label width, so they go in the value column.
			b.WriteString(renderInfoRow("Address", a.Address+" "+infoDimStyle.Render("("+wiredIPv6AddressDetail(a)+")")))
		}

		return b.String()
	}

	// A failed read is only surfaced when the user explicitly asked for it
	// (--ipv6 or -A). The default "show all" view hides it.
	if !cmd.IPv6 && !cmd.All {
		return ""
	}

	// Without HECI/admin, WSMAN can't run; the top-of-output banner explains it.
	if !heciAvailable {
		return ""
	}

	if result.WSMANUnavailable != "" {
		return renderInfoHeader(wiredIPv6Title) +
			infoIndent + infoYellowStyle.Render(unavailableValue(result.WSMANUnavailable)) + "\n"
	}

	return renderInfoHeader(wiredIPv6Title) +
		infoIndent + infoRedStyle.Render(wiredIPv6ReadFailed) + "\n"
}

func wiredIPv6StateValue(status *WiredIPv6Status) string {
	switch {
	case !status.Supported:
		return "Not supported"
	case status.Enabled:
		return "Enabled"
	default:
		return "Disabled"
	}
}

func wiredIPv6AddressDetail(a ipv6portsettings.AddressInfo) string {
	return a.Type.String() + ", " + a.State.String()
}

func buildProxySection(result *InfoResult, cmd *AmtInfoCmd, showAll, heciAvailable bool) string {
	if !showAll && !cmd.Proxy {
		return ""
	}

	if result.ProxyAccessPoints != nil && len(*result.ProxyAccessPoints) > 0 {
		var b strings.Builder

		b.WriteString(renderInfoHeader("HTTP Proxy Configuration"))

		for _, ap := range *result.ProxyAccessPoints {
			b.WriteString(renderInfoRow("Address", ap.Address))
			b.WriteString(renderInfoRow("Port", strconv.Itoa(ap.Port)))
			b.WriteString(renderInfoRow("Type", ap.InfoFormat))
			b.WriteString(renderInfoRow("Network DNS Suffix", ap.NetworkDnsSuffix))
			b.WriteString("\n")
		}

		return b.String()
	}

	// Empty/missing proxy info is only surfaced when the user explicitly asked
	// for it (--proxy or -A). The default "show all" view hides it.
	if !cmd.Proxy && !cmd.All {
		return ""
	}

	if result.ProxyAccessPoints != nil {
		return renderInfoHeader("HTTP Proxy Configuration") +
			infoIndent + infoDimStyle.Render("No HTTP proxy access points configured") + "\n"
	}

	// Without HECI/admin, WSMAN can't run and "could not be retrieved" is just
	// noise — the top-of-output banner already explains the situation.
	if !heciAvailable {
		return ""
	}

	if result.WSMANUnavailable != "" {
		return renderInfoHeader("HTTP Proxy Configuration") +
			infoIndent + infoYellowStyle.Render(unavailableValue(result.WSMANUnavailable)) + "\n"
	}

	return renderInfoHeader("HTTP Proxy Configuration") +
		infoIndent + infoRedStyle.Render("Proxy configuration could not be retrieved") + "\n"
}

func buildUPIDSection(result *InfoResult, cmd *AmtInfoCmd, showAll bool) string {
	if (!showAll && !cmd.UPID) || result.UPID == nil {
		return ""
	}

	var b strings.Builder

	b.WriteString(renderInfoHeader("Intel UPID"))

	for _, line := range strings.Split(result.UPID.String(), "\n") {
		if strings.HasPrefix(line, "---") {
			continue
		}

		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			label := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])

			if label == "OEM_PLATFORM_ID_TYPE" {
				label = "Platform ID Type"
			}

			b.WriteString(renderInfoRow(label, value))
		}
	}

	return b.String()
}

// buildCertsSection renders the Certificate Hashes block.
// When twoCol is true and there are more than a handful of certs, the list
// is split into two side-by-side halves to reduce vertical space.
func buildCertsSection(result *InfoResult, cmd *AmtInfoCmd, showAll, twoCol bool) string {
	if !showAll && !cmd.Cert {
		return ""
	}

	if len(result.CertificateHashes) == 0 {
		if cmd.Cert {
			return renderInfoHeader("Certificate Hashes") +
				infoIndent + infoDimStyle.Render("No certificate hashes found") + "\n"
		}

		return ""
	}

	names := make([]string, 0, len(result.CertificateHashes))
	for name := range result.CertificateHashes {
		names = append(names, name)
	}

	sort.Strings(names)

	renderHalf := func(subset []string) string {
		l := list.New().
			EnumeratorStyle(infoDimStyle).
			ItemStyleFunc(func(_ list.Items, _ int) lipgloss.Style {
				return lipgloss.NewStyle()
			})

		for _, name := range subset {
			cert := result.CertificateHashes[name]

			var flags []string
			if cert.IsDefault {
				flags = append(flags, "Default")
			}

			if cert.IsActive {
				flags = append(flags, "Active")
			}

			title := infoCertNameStyle.Render(name)
			if len(flags) > 0 {
				title += " " + infoDimStyle.Render("("+strings.Join(flags, ", ")+")")
			}

			sub := list.New(infoDimStyle.Render(cert.Algorithm + ": " + cert.Hash)).
				Enumerator(func(_ list.Items, _ int) string { return "" })

			l.Item(title).Item(sub)
		}

		return l.String()
	}

	var body string

	if twoCol && len(names) > 4 {
		mid := (len(names) + 1) / 2
		leftList := renderHalf(names[:mid])
		rightList := lipgloss.NewStyle().MarginLeft(4).Render(renderHalf(names[mid:]))
		body = lipgloss.JoinHorizontal(lipgloss.Top, leftList, rightList)
	} else {
		body = renderHalf(names)
	}

	return renderInfoHeader("Certificate Hashes") + indentBlock(body, infoIndent) + "\n"
}

func buildUserCertsSection(result *InfoResult, cmd *AmtInfoCmd) string {
	if !cmd.All && !cmd.UserCert {
		return ""
	}

	if len(result.UserCerts) == 0 {
		// nil means the read failed; an empty map is a successful read with no certificates.
		if result.UserCerts == nil && result.WSMANUnavailable != "" {
			return renderInfoHeader("Public Key Certificates") +
				infoIndent + infoYellowStyle.Render(unavailableValue(result.WSMANUnavailable)) + "\n"
		}

		if cmd.UserCert {
			return renderInfoHeader("Public Key Certificates") +
				infoIndent + infoDimStyle.Render("No public key certificates found") + "\n"
		}

		return ""
	}

	names := make([]string, 0, len(result.UserCerts))
	for name := range result.UserCerts {
		names = append(names, name)
	}

	sort.Strings(names)

	l := list.New().
		EnumeratorStyle(infoDimStyle).
		ItemStyleFunc(func(_ list.Items, _ int) lipgloss.Style {
			return lipgloss.NewStyle()
		})

	for _, name := range names {
		cert := result.UserCerts[name]

		var flags []string
		if cert.TrustedRootCertificate {
			flags = append(flags, "TrustedRoot")
		}

		if cert.ReadOnlyCertificate {
			flags = append(flags, "ReadOnly")
		}

		title := infoCertNameStyle.Render(name)
		if len(flags) > 0 {
			title += " " + infoDimStyle.Render("("+strings.Join(flags, ", ")+")")
		}

		l.Item(title)
	}

	return renderInfoHeader("Public Key Certificates") + indentBlock(l.String(), infoIndent) + "\n"
}

// getOSIPAddress gets the OS IP address for a given MAC address
func (s *InfoService) getOSIPAddress(macAddr string) string {
	if macAddr == zeroMAC {
		return zeroIP
	}

	// Parse MAC address
	macBytes := make([]byte, 6)
	macParts := strings.Split(macAddr, ":")

	for i, part := range macParts {
		if i >= 6 {
			break
		}

		val, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return notFoundIP
		}

		macBytes[i] = uint8(val)
	}

	// Get network interfaces
	interfaces, err := net.Interfaces()
	if err != nil {
		return notFoundIP
	}

	// Find matching interface
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		// Compare MAC addresses
		if len(iface.HardwareAddr) == 6 {
			match := true

			for i := 0; i < 6; i++ {
				if iface.HardwareAddr[i] != macBytes[i] {
					match = false

					break
				}
			}

			if match {
				addrs, err := iface.Addrs()
				if err != nil {
					continue
				}

				// Find IPv4 address
				for _, addr := range addrs {
					ipNet, ok := addr.(*net.IPNet)
					if ok && !ipNet.IP.IsLoopback() {
						if ipNet.IP.To4() != nil {
							return ipNet.IP.String()
						}
					}
				}
			}
		}
	}

	return notFoundIP
}

// getMajorVersion extracts the major version number from an AMT version string
func (s *InfoService) getMajorVersion(version string) (int, error) {
	parts := strings.Split(version, ".")
	if len(parts) < 1 {
		return 0, fmt.Errorf("invalid AMT version format")
	}

	majorVersion, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, fmt.Errorf("invalid AMT version: %w", err)
	}

	return majorVersion, nil
}

// ensureWSMANClient sets up s.wsman once if not already initialized.
// Uses the AMT password if available, otherwise falls back to LSA credentials.
func (s *InfoService) ensureWSMANClient(controlMode int) error {
	if s.wsmanBlocked {
		return fmt.Errorf("WSMAN requests blocked after authentication failure")
	}

	if s.wsman != nil {
		return nil
	}

	if controlMode == 0 {
		return fmt.Errorf("device is in pre-provisioning mode")
	}

	username := "admin"
	password := s.password

	// If no password provided, use local system account credentials
	if password == "" {
		lsa, err := s.amtCommand.GetLocalSystemAccount()
		if err != nil {
			return s.wsmanFailed(fmt.Errorf("failed to get local system account: %w", err))
		}

		username = lsa.Username
		password = lsa.Password
	}

	// SetupWsmanClient falls back to HECI/LME when LMS is absent; no need to gate on LMS here.
	wsmanClient := newInfoServiceWSMANClient()

	var tlsConfig *tls.Config
	if s.localTLSEnforced {
		tlsConfig = certs.GetTLSConfig(&controlMode, nil, s.skipAMTCertCheck, nil)
	} else {
		tlsConfig = &tls.Config{InsecureSkipVerify: s.skipAMTCertCheck}
	}

	if err := wsmanClient.SetupWsmanClient(username, password, s.localTLSEnforced, log.GetLevel() == log.TraceLevel, tlsConfig); err != nil {
		if closeErr := wsmanClient.Close(); closeErr != nil {
			log.Debugf("failed to close WSMAN client after setup failure: %v", closeErr)
		}

		return s.wsmanFailed(fmt.Errorf("failed to setup WSMAN client: %w", err))
	}

	s.wsman = wsmanClient
	s.ownsWSMANClient = true

	return nil
}

// closeWSMAN closes the service's WSMAN client, if any, and releases it. Over
// LME, a held connection keeps the MEI device open, and the next call in the
// same process would fail with "device busy". A close failure is only logged.
func (s *InfoService) closeWSMAN() {
	if s.wsman == nil {
		return
	}

	if err := s.wsman.Close(); err != nil {
		log.Debugf("closing WSMAN client: %v", err)
	}

	s.wsman = nil
	s.ownsWSMANClient = false
}

// getUserCertificates retrieves public key certificates via WSMAN
func (s *InfoService) getUserCertificates() (map[string]UserCert, error) {
	if s.wsman == nil {
		return nil, fmt.Errorf("WSMAN client not available")
	}

	publicKeyCerts, err := s.wsman.GetPublicKeyCerts()
	if err != nil {
		return nil, s.wsmanFailed(fmt.Errorf("failed to get public key certificates: %w", err))
	}

	userCertMap := make(map[string]UserCert)

	for _, cert := range publicKeyCerts {
		name := utils.GetTokenFromKeyValuePairs(cert.Subject, "CN")
		if name == "" {
			name = cert.InstanceID
		}

		userCertMap[name] = UserCert{
			Subject:                cert.Subject,
			Issuer:                 cert.Issuer,
			TrustedRootCertificate: cert.TrustedRootCertificate,
			ReadOnlyCertificate:    cert.ReadOnlyCertificate,
		}
	}

	return userCertMap, nil
}

// getMPSInfoFromWSMAN retrieves MPS hostname and port via WSMAN ManagementPresenceRemoteSAP.
func (s *InfoService) getMPSInfoFromWSMAN() (hostname string, port int, err error) {
	if s.wsman == nil {
		// Unread only if WSMAN failed; in pre-provisioning it does not apply.
		s.mpsReadFailed = s.wsmanErr != nil

		return "", 0, fmt.Errorf("WSMAN client not available")
	}

	if !s.mpsRead {
		s.mpsRead = true
		items, readErr := s.wsman.GetMPSSAP()
		s.mpsErr = readErr

		if readErr != nil {
			s.mpsReadFailed = true
			s.wsmanFailed(fmt.Errorf("failed to get MPS SAP: %w", readErr))

			if s.wsmanStatus != "" {
				s.recordPostWSMANFailure(readErr)
			}
		} else {
			s.mpsCount = len(items)
			if len(items) > 0 {
				s.mpsHostname = items[0].AccessInfo
				s.mpsPort = items[0].Port
			}
		}
	}

	if s.mpsErr != nil {
		return "", 0, fmt.Errorf("failed to get MPS SAP: %w", s.mpsErr)
	}

	if s.mpsCount == 0 {
		return "", 0, fmt.Errorf("no MPS entries found")
	}

	return s.mpsHostname, s.mpsPort, nil
}

// getWiredIPv6Status reads the wired IPv6 status via WSMAN. Only a requested
// read records a failure as a WSMAN failure, which marks every WSMAN-backed
// field unavailable.
func (s *InfoService) getWiredIPv6Status(requested bool) (WiredIPv6Status, error) {
	if s.wsman == nil {
		return WiredIPv6Status{}, fmt.Errorf("WSMAN client not available")
	}

	status, err := ReadWiredIPv6Status(s.wsman)
	if err != nil {
		err = fmt.Errorf("failed to get wired IPv6 status: %w", err)
		if requested {
			return WiredIPv6Status{}, s.wsmanFailed(err)
		}

		return WiredIPv6Status{}, err
	}

	return status, nil
}

// getProxyAccessPoints retrieves HTTP proxy access points via WSMAN.
func (s *InfoService) getProxyAccessPoints() ([]ProxyAccessPoint, error) {
	if s.wsman == nil {
		return nil, fmt.Errorf("WSMAN client not available")
	}

	items, err := s.wsman.GetHTTPProxyAccessPoints()
	if err != nil {
		return nil, s.wsmanFailed(fmt.Errorf("failed to get HTTP proxy access points: %w", err))
	}

	proxies := make([]ProxyAccessPoint, 0, len(items))
	for _, ap := range items {
		proxies = append(proxies, ProxyAccessPoint{
			Address:          ap.AccessInfo,
			Port:             ap.Port,
			NetworkDnsSuffix: ap.NetworkDnsSuffix,
			InfoFormat:       proxyInfoFormatString(ap.InfoFormat),
		})
	}

	return proxies, nil
}

func proxyInfoFormatString(format int) string {
	switch ipshttp.InfoFormat(format) {
	case ipshttp.InfoFormatIPv4:
		return "IPv4"
	case ipshttp.InfoFormatIPv6:
		return "IPv6"
	case ipshttp.InfoFormatFQDN:
		return proxyInfoFQDN
	default:
		return "Unknown"
	}
}
