/*********************************************************************
 * Copyright (c) Intel Corporation 2021
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package rps

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
)

// AMTActivationServer struct represents the connection to RPS
type AMTActivationServer struct {
	URL   string
	Conn  *websocket.Conn
	Proxy string
	// Command and SubCommand name the flow being run; they pick the exit code of a failure.
	Command    string
	SubCommand string
}

func ExecuteCommand(req *Request) error {
	// setCommandMethod appends the arguments to req.Command, so keep the bare command.
	command := req.Command

	setCommandMethod(req)

	startMessage, err := PrepareInitialMessage(req)
	if err != nil {
		return err
	}

	config := ExecutorConfig{
		URL:              req.URL,
		Proxy:            req.Proxy,
		LocalTlsEnforced: req.LocalTlsEnforced,
		SkipAmtCertCheck: req.SkipAmtCertCheck,
		ControlMode:      req.ControlMode,
		SkipCertCheck:    req.SkipCertCheck,
		TLSTunnel:        req.TLSTunnel,
		Command:          command,
		SubCommand:       req.SubCommand,
	}

	executor, err := NewExecutor(config)
	if err != nil {
		return err
	}

	return executor.MakeItSo(startMessage)
}

func setCommandMethod(flags *Request) {
	switch flags.Command {
	case utils.CommandActivate:
		flags.Command += " --profile " + flags.Profile
	case utils.CommandDeactivate:
		flags.Command += " --password " + flags.Password
	case utils.CommandMaintenance:
		flags.Command += " -password " + flags.Password

		task := flags.SubCommand
		if task == utils.SubCommandSyncClock {
			task = utils.SubCommandSyncTime
		}

		flags.Command += " --" + task
		if task == utils.SubCommandChangePassword && flags.StaticPassword != "" {
			flags.Command += " " + flags.StaticPassword
		}
	}

	if flags.Force {
		flags.Command += " -f"
	}
}

// TODO: suggest this be renamed to RemoteProvisioningService
func NewAMTActivationServer(URL, proxy string) AMTActivationServer {
	amtactivationserver := AMTActivationServer{
		URL:   URL,
		Proxy: proxy,
	}

	return amtactivationserver
}

func PrepareInitialMessage(flags *Request) (Message, error) {
	payload := NewPayload()

	return payload.CreateMessageRequest(*flags)
}

// Connect is used to connect to the RPS Server
func (amt *AMTActivationServer) Connect(skipCertCheck bool) error {
	log.Info("connecting to ", amt.URL)
	log.Info(amt.URL)

	var err error

	websocketDialer := websocket.Dialer{
		HandshakeTimeout: utils.WebSocketTimeout * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipCertCheck, //nolint:gosec // self signed certs could be used
		},
	}

	if amt.Proxy != "" {
		// Parse the URL of the proxy.
		proxyURL, err := url.Parse(amt.Proxy)
		if err != nil {
			panic(err)
		}

		websocketDialer.Proxy = func(*http.Request) (*url.URL, error) {
			return proxyURL, nil
		}
	} else {
		websocketDialer.Proxy = http.ProxyFromEnvironment
	}

	var resp *http.Response

	amt.Conn, resp, err = websocketDialer.Dial(amt.URL, nil)
	if err != nil {
		if resp != nil {
			defer resp.Body.Close()
		}

		return err
	}

	log.Info("connected to ", amt.URL)

	return nil
}

// Close closes the connection to rps
func (amt *AMTActivationServer) Close() error {
	log.Info("closed RPS connection")

	err := amt.Conn.Close()
	if err != nil {
		return err
	}

	return nil
}

// Send is used for sending data to the RPS Server
func (amt *AMTActivationServer) Send(data Message) error {
	dataToSend, err := json.Marshal(data)
	if err != nil {
		log.Error("unable to marshal activationResponse to JSON")

		return err
	}

	log.Debug("sending message to RPS")

	err = amt.Conn.WriteMessage(websocket.TextMessage, dataToSend)
	if err != nil {
		return err
	}

	return nil
}

// Listen is used for listening to responses from RPS
func (amt *AMTActivationServer) Listen() chan []byte {
	log.Debug("listening to RPS...")

	dataChannel := make(chan []byte)

	go func() {
		defer close(dataChannel)

		for {
			_, message, err := amt.Conn.ReadMessage()
			if err != nil {
				log.Error("error:", err)

				break
			}

			dataChannel <- message
		}
	}()

	return dataChannel
}

// ProcessedMessage holds the result of processing an RPS message.
type ProcessedMessage struct {
	TLSSessionID string
	Payload      []byte
	Method       string // Original RPS method (e.g. "wsman", "tls_data", "port_switch")
	Terminal     bool
}

// ProcessMessage inspects RPS messages, decodes the base64 payload from the server and relays it to LMS.
func (amt *AMTActivationServer) ProcessMessage(message []byte) (ProcessedMessage, error) {
	log.Debug("received message from RPS")
	log.Tracef("  <- Raw message: %s", sanitizeText(string(message)))

	activation := Message{}

	err := json.Unmarshal(message, &activation)
	if err != nil {
		log.Error(err)

		return ProcessedMessage{Terminal: true}, fmt.Errorf("failed to parse RPS message: %w", err)
	}

	log.Debugf("  <- Method: %s, Status: %s", sanitizeText(activation.Method), sanitizeText(activation.Status))

	if activation.Method == "heartbeat_request" {
		heartbeat, _ := amt.GenerateHeartbeatResponse(activation)

		return ProcessedMessage{Payload: heartbeat, Method: "heartbeat"}, nil
	}

	// TLS tunnel data - decode and pass raw bytes through to LMS
	if activation.Method == MethodTLSData {
		msgPayload, err := base64.StdEncoding.DecodeString(activation.Payload)
		if err != nil {
			return ProcessedMessage{Terminal: true}, fmt.Errorf("failed to decode tls_data payload: %w", err)
		}

		log.Debugf("TLS tunnel: passing through %d bytes to LMS", len(msgPayload))

		return ProcessedMessage{Payload: msgPayload, Method: MethodTLSData, TLSSessionID: activation.TLSSessionID}, nil
	}

	// Port switch - RPS wants us to reconnect on a TLS port
	if activation.Method == MethodPortSwitch {
		log.Info("Received port_switch from RPS")

		return ProcessedMessage{Payload: []byte(activation.Payload), Method: MethodPortSwitch}, nil
	}

	switch activation.Method {
	case "success":
		return ProcessedMessage{Terminal: true}, amt.processSuccess(activation.Message)
	case "error":
		return ProcessedMessage{Terminal: true}, amt.processError(activation.Message)
	}

	msgPayload, err := base64.StdEncoding.DecodeString(activation.Payload)
	if err != nil {
		log.Error("unable to decode base64 payload from RPS")

		return ProcessedMessage{Terminal: true}, fmt.Errorf("unable to decode base64 payload from RPS: %w", err)
	}

	log.Trace("PAYLOAD:" + sanitizeText(string(msgPayload)))

	return ProcessedMessage{Payload: msgPayload, Method: activation.Method}, nil
}

// processSuccess logs the result of a finished flow. It returns the exit-code error of a failed
// component, or nil when every component succeeded.
func (amt *AMTActivationServer) processSuccess(message string) error {
	statusMessage := StatusMessage{}

	err := json.Unmarshal([]byte(message), &statusMessage)
	if err != nil {
		log.Error(err)
		log.Info(sanitizeText(message))

		return nil
	}

	statusMessage.sanitize()
	logStatusMessage(statusMessage)

	// The flow succeeded, but a component that does not end the flow (network, TLS, CIRA,
	// AMT features, unconfiguration) may still have failed: report it through the exit code.
	failed := firstFailedComponent(statusMessage.Components)
	if failed == nil {
		return nil
	}

	// Older RPS releases send no code for a failed component: the row above is all there is.
	if failed.Code != "" {
		log.Error(formatProvisioningError(failed, amt.SubCommand))
	}

	return amt.exitCodeForFailure(failed)
}

// processError logs a failed flow and returns its exit-code error. The structured Error block,
// when present, only refines which exit code is used.
func (amt *AMTActivationServer) processError(message string) error {
	statusMessage := StatusMessage{}

	err := json.Unmarshal([]byte(message), &statusMessage)
	if err != nil {
		// Plain-text error, e.g. a failure RPS raises before its state machine starts.
		log.Error(sanitizeText(message))

		return amt.exitCodeForUnstructuredError()
	}

	statusMessage.sanitize()

	if statusMessage.Error == nil {
		// Older RPS without the structured failure: legacy single-line error. A JSON
		// message with no Status would log an empty line, so show the message itself.
		if statusMessage.Status == "" {
			log.Error(sanitizeText(message))
		} else {
			log.Error(statusMessage.Status)
		}

		return amt.exitCodeForUnstructuredError()
	}

	// Structured failure: per-component summary (when present), the flow's own status text,
	// then one line naming the failing component, step, code and reason.
	if statusMessage.Components != nil {
		logStatusMessage(statusMessage)
	}

	failure := statusMessage.Error

	// Keep the task-specific Status unless the structured line already says the same thing.
	if statusMessage.Status != "" && statusMessage.Status != failure.Reason {
		log.Error(statusMessage.Status)
	}

	log.Error(formatProvisioningError(failure, amt.SubCommand))

	return amt.exitCodeForFailure(failure)
}

// logStatusMessage reports the activation result. When RPS provides the structured
// per-component breakdown (rps#2665) it is rendered as an aligned summary with a status
// glyph per component; otherwise the legacy flat status fields are logged for
// compatibility with older RPS releases.
func logStatusMessage(statusMessage StatusMessage) {
	c := statusMessage.Components
	if c == nil {
		// Older RPS without the structured breakdown: log the legacy flat fields.
		log.Info("Status: " + statusMessage.Status)
		log.Info("Network: " + statusMessage.Network)
		log.Info("CIRA: " + statusMessage.CIRAConnection)
		log.Info("TLS: " + statusMessage.TLSConfiguration)

		return
	}

	log.Info("Provisioning and Configuration Result : ")

	// Every component surfaces its own mode inline (e.g. Activation shows [ACM]).
	components := []struct {
		label    string
		result   *ComponentResult
		showMode bool
	}{
		{"Activation", c.Activation, true},
		{componentNetwork, c.Network, true},
		{"Wired Network", c.WiredNetwork, true},
		{"Wireless Network", c.WirelessNetwork, true},
		{componentTLS, c.TLS, true},
		{"CIRA Proxy", c.CIRAProxy, true},
		{"CIRA Connection", c.CIRAConnection, true},
		{"AMT Features", c.Features, true},
		{componentUnconfiguration, c.Unconfiguration, true},
	}

	// Align labels to the widest reportable component so the rows line up.
	width := 0

	for _, comp := range components {
		if reportableComponent(comp.result) && len(comp.label) > width {
			width = len(comp.label)
		}
	}

	for _, comp := range components {
		logComponentResult(comp.label, comp.result, comp.showMode, width)
	}
}

// reportableComponent reports whether a component belongs in the summary. RPS sends a
// NotApplicable entry for every component that was not part of the configuration (and omits
// components it never reported); both are dropped so the summary shows only the steps that ran.
func reportableComponent(result *ComponentResult) bool {
	return result != nil && result.Result != ComponentResultNotApplicable
}

// logComponentResult logs a single aligned component row, skipping components that are not
// reportable (unreported or NotApplicable). Failures are logged at error level so they stay visible.
func logComponentResult(label string, result *ComponentResult, showMode bool, width int) {
	if !reportableComponent(result) {
		return
	}

	// Row: two-space indent, then the padded "label:" so detail columns line up.
	line := fmt.Sprintf("  %-*s", width+1, label+":")

	// Append the mode inline as [Mode] (e.g. [ACM]) when the component carries one.
	detail := result.Details
	if showMode && result.Mode != "" {
		if detail != "" {
			detail += " "
		}

		detail += "[" + result.Mode + "]"
	}

	if detail != "" {
		line += " " + detail
	}

	if result.Result == ComponentResultFailure {
		line += failureSuffix(result)
		log.Error(line)

		// Second row: what the code means, so the cause is readable without the RPS logs.
		if explanation := failureExplanation(result); explanation != "" {
			log.Error(fmt.Sprintf("  %-*s %s", width+1, "", explanation))
		}
	} else {
		log.Info(line)
	}
}

// failureExplanation renders the description of a failed component's code, with the underlying
// error text when RPS sent one. Empty when RPS sent neither, or when it only repeats Details.
// The error text is left out when it only repeats the description.
func failureExplanation(result *ComponentResult) string {
	explanation := result.Reason
	if explanation == result.Details {
		explanation = ""
	}

	if result.Detail != "" && result.Detail != result.Details && result.Detail != result.Reason {
		if explanation == "" {
			return result.Detail
		}

		explanation += " (" + result.Detail + ")"
	}

	return explanation
}

// failureSuffix renders the structured failure detail RPS attaches to a failed component
// (code, step, WSMAN call, AMT return value, HTTP status) as
// " [CODE @ STEP, Class.Method, ReturnValue N, HTTP N]". Empty when the RPS release did not send
// any of them, so legacy rows are unchanged.
func failureSuffix(result *ComponentResult) string {
	parts := []string{}

	code, step := result.Code, result.Step

	if code != "" {
		if step != "" {
			code += " @ " + step
		}

		parts = append(parts, code)
	} else if step != "" {
		parts = append(parts, "@ "+step)
	}

	if result.WsmanCall != "" {
		parts = append(parts, result.WsmanCall)
	}

	if result.AmtReturnValue != nil {
		parts = append(parts, fmt.Sprintf("ReturnValue %d", *result.AmtReturnValue))
	}

	if result.HttpStatus != nil {
		parts = append(parts, fmt.Sprintf("HTTP %d", *result.HttpStatus))
	}

	if len(parts) == 0 {
		return ""
	}

	return " [" + strings.Join(parts, ", ") + "]"
}

// componentTLS is the TLS component name: both its summary label and its name on the wire.
const componentTLS = "TLS"

// componentNetwork is the shared network setup component name: both its summary label and its
// name on the wire.
const componentNetwork = "Network"

// componentUnconfiguration is the unconfiguration component name: both its summary label and its
// name on the wire.
const componentUnconfiguration = "Unconfiguration"

// componentTimeSync is the clock sync component name on the wire: a step of activation, or the
// maintenance time-sync task.
const componentTimeSync = "TimeSync"

// sanitizeText replaces characters that change how a terminal or log viewer renders text
// received from RPS with spaces: control characters (escape sequences, forged log lines),
// format characters (bidirectional overrides, zero-width characters) and the Unicode line and
// paragraph separators.
func sanitizeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}

		return r
	}, s)
}

// sanitize makes every server-supplied string of the status message safe to print, in place.
// It runs once, right after the message is parsed, so no later log line can skip it.
func (s *StatusMessage) sanitize() {
	s.Status = sanitizeText(s.Status)
	s.Network = sanitizeText(s.Network)
	s.CIRAConnection = sanitizeText(s.CIRAConnection)
	s.TLSConfiguration = sanitizeText(s.TLSConfiguration)

	if c := s.Components; c != nil {
		for _, result := range c.all() {
			if result == nil {
				continue
			}

			result.Result = sanitizeText(result.Result)
			result.Mode = sanitizeText(result.Mode)
			result.Details = sanitizeText(result.Details)
			result.Code = sanitizeText(result.Code)
			result.Step = sanitizeText(result.Step)
			result.Reason = sanitizeText(result.Reason)
			result.WsmanCall = sanitizeText(result.WsmanCall)
			result.Detail = sanitizeText(result.Detail)
		}
	}

	if e := s.Error; e != nil {
		e.Code = sanitizeText(e.Code)
		e.Component = sanitizeText(e.Component)
		e.Step = sanitizeText(e.Step)
		e.Reason = sanitizeText(e.Reason)
		e.WsmanCall = sanitizeText(e.WsmanCall)
		e.Detail = sanitizeText(e.Detail)
	}
}

// firstFailedComponent returns the first component of a successful flow that reported a failure,
// as a failure the exit-code mapping understands, or nil when every component succeeded.
// "First" is the order of the summary rows below, not the order RPS ran the steps (RPS does not
// send that). A process has one exit code, so when several components failed this one sets it;
// every failure is still shown in its own summary row.
func firstFailedComponent(c *ComponentResults) *ProvisioningError {
	if c == nil {
		return nil
	}

	components := []struct {
		name   string
		result *ComponentResult
	}{
		{componentNetwork, c.Network},
		{"WiredNetwork", c.WiredNetwork},
		{"WirelessNetwork", c.WirelessNetwork},
		{componentTLS, c.TLS},
		{"CIRAProxy", c.CIRAProxy},
		{"CIRAConnection", c.CIRAConnection},
		{"Features", c.Features},
		{componentUnconfiguration, c.Unconfiguration},
	}

	for _, comp := range components {
		if comp.result != nil && comp.result.Result == ComponentResultFailure {
			// Reason describes the code; older RPS releases send only the Details text.
			reason := comp.result.Reason
			if reason == "" {
				reason = comp.result.Details
			}

			return &ProvisioningError{
				Code:           comp.result.Code,
				Component:      comp.name,
				Step:           comp.result.Step,
				Reason:         reason,
				AmtReturnValue: comp.result.AmtReturnValue,
				HttpStatus:     comp.result.HttpStatus,
				WsmanCall:      comp.result.WsmanCall,
				Detail:         comp.result.Detail,
			}
		}
	}

	return nil
}

// failureLabel names the flow that failed, so a deactivation or maintenance failure is not
// reported as a provisioning failure. RPS reports maintenance time sync under the TimeSync
// component, so the active maintenance subcommand decides its label; during activation the
// same component is the clock step of provisioning.
func failureLabel(component, subCommand string) string {
	switch component {
	case "Deactivation":
		return "Deactivation failed"
	case "Maintenance":
		return "Maintenance failed"
	case componentTimeSync:
		if isMaintenanceSubCommand(subCommand) {
			return "Maintenance failed"
		}
	}

	return "Provisioning failed"
}

// isMaintenanceSubCommand reports whether the running subcommand is a maintenance task.
func isMaintenanceSubCommand(subCommand string) bool {
	switch subCommand {
	case utils.SubCommandSyncClock, utils.SubCommandSyncTime, utils.SubCommandSyncHostname,
		utils.SubCommandSyncIP, utils.SubCommandChangePassword, utils.SubCommandSyncDeviceInfo:
		return true
	}

	return false
}

// formatProvisioningError renders the final structured failure as one readable line:
//
//	Provisioning failed [WirelessNetwork/ADD_WIFI_SETTINGS] AMT_PT_UNSUPPORTED: <reason> (AMT_WiFiPortConfigurationService.AddWiFiSettings; AMT ReturnValue 2066)
func formatProvisioningError(e *ProvisioningError, subCommand string) string {
	location := e.Component
	if e.Step != "" {
		location += "/" + e.Step
	}

	line := fmt.Sprintf("%s [%s] %s: %s", failureLabel(e.Component, subCommand), location, e.Code, e.Reason)

	extras := []string{}
	if e.WsmanCall != "" {
		extras = append(extras, e.WsmanCall)
	}

	if e.AmtReturnValue != nil {
		extras = append(extras, fmt.Sprintf("AMT ReturnValue %d", *e.AmtReturnValue))
	}

	if e.HttpStatus != nil {
		extras = append(extras, fmt.Sprintf("HTTP %d", *e.HttpStatus))
	}

	// A Detail that only repeats the Reason is left out.
	if e.Detail != "" && e.Detail != e.Reason {
		extras = append(extras, e.Detail)
	}

	if len(extras) > 0 {
		line += " (" + strings.Join(extras, "; ") + ")"
	}

	return line
}

// exitCodeForFailure maps the failing component of a structured RPS failure to the existing
// rpc-go exit code family (100-199). Maintenance failures are mapped from the maintenance
// subcommand that was running, since RPS reports them all under the Maintenance component.
// Details carries only the catalog code: the full reason was already logged once by
// formatProvisioningError, so the exit line printed on exit does not repeat it.
func (amt *AMTActivationServer) exitCodeForFailure(e *ProvisioningError) utils.CustomError {
	var code utils.CustomError

	switch e.Component {
	case "Activation":
		code = utils.ActivationFailed
	case componentNetwork:
		// The shared network setup that runs before RPS knows which interfaces the device has.
		code = utils.NetworkConfigurationFailed
	case "WiredNetwork":
		// Same code as a wired failure in local mode, as WirelessNetwork already is.
		code = utils.WiredConfigurationFailed
	case "WirelessNetwork":
		code = utils.WiFiConfigurationFailed
	case componentTLS:
		code = utils.TLSConfigurationFailed
	case "CIRAProxy", "CIRAConnection":
		code = utils.CIRAConfigurationFailed
	case "Features":
		code = utils.AMTFeaturesConfigurationFailed
	case componentUnconfiguration:
		code = utils.DeleteConfigsFailed
	case "Deactivation":
		code = utils.DeactivationFailed
	case "Maintenance", componentTimeSync:
		code = amt.maintenanceExitCode(e.Component)
	default:
		code = utils.GenericFailure
	}

	code.Details = e.Code

	return code
}

// exitCodeForUnstructuredError picks the exit code for an "error" message that carries no
// structured Error block (an older RPS, or a failure raised before the RPS state machine starts).
// The command being run names the flow that failed.
func (amt *AMTActivationServer) exitCodeForUnstructuredError() utils.CustomError {
	switch amt.Command {
	case utils.CommandActivate:
		return utils.ActivationFailed
	case utils.CommandDeactivate:
		return utils.DeactivationFailed
	case utils.CommandMaintenance:
		return amt.maintenanceExitCode("Maintenance")
	}

	return utils.GenericFailure
}

// maintenanceExitCode picks the maintenance exit code from the subcommand being run.
func (amt *AMTActivationServer) maintenanceExitCode(component string) utils.CustomError {
	switch amt.SubCommand {
	case utils.SubCommandSyncClock, utils.SubCommandSyncTime:
		return utils.SyncClockFailed
	case utils.SubCommandSyncHostname:
		return utils.SyncHostnameFailed
	case utils.SubCommandSyncIP:
		return utils.SyncIpFailed
	case utils.SubCommandChangePassword:
		return utils.ChangePasswordFailed
	case utils.SubCommandSyncDeviceInfo:
		return utils.SyncDeviceInfoFailed
	}

	// Not a maintenance run: a time sync failure here is the clock step of an activation flow.
	if component == componentTimeSync {
		return utils.ActivationFailed
	}

	return utils.GenericFailure
}

func (amt *AMTActivationServer) GenerateHeartbeatResponse(activation Message) ([]byte, error) {
	activation.Method = "heartbeat_response"
	activation.Status = "success"

	err := amt.Send(activation)
	if err != nil {
		log.Error("Heartbeat send failure")

		return nil, err
	}

	return []byte("heartbeat"), nil
}
