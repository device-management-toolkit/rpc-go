/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package configure

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/amt/environmentdetection"
	"github.com/device-management-toolkit/rpc-go/v2/internal/commands"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.org/x/term"
)

// CIRACmd represents CIRA configuration
type CIRACmd struct {
	ConfigureBaseCmd

	MPSPassword            string   `help:"MPS Password" env:"MPS_PASSWORD" name:"mpspassword"`
	MPSAddress             string   `help:"MPS Address" env:"MPS_ADDRESS" name:"mpsaddress" kong:"required"`
	MPSCert                string   `help:"MPS Root Public Certificate" env:"MPS_CERT" name:"mpscert" kong:"required"`
	EnvironmentDetection   []string `help:"Environment Detection (comma separated)" env:"ENVIRONMENT_DETECTION" name:"envdetection"`
	GenerateRandomPassword bool     `help:"Generate Random Password for connection with MPS" env:"GENERATE_RANDOM_PASSWORD" name:"generateRandomPassword"`
	DeleteCert             string   `help:"Instance ID of a user trusted root certificate to delete when the AMT certificate store is full (listed in the error message)" name:"deleteCert"`
}

// AfterApply runs AMT setup before printing a warning for an MPS password supplied on the CLI.
func (cmd *CIRACmd) AfterApply(amtCommand amt.Interface) error {
	if err := cmd.AMTBaseCmd.AfterApply(amtCommand); err != nil {
		return err
	}

	commands.WarnIfCredentialsOnCLI(commands.CredentialCLI{Value: cmd.MPSPassword, FlagName: []string{"mpspassword"}})

	return nil
}

// BeforeApply validates the CIRA configuration command before execution
func (cmd *CIRACmd) Validate() error {
	// 1. Validate required non-password inputs first so we can fail fast without prompting
	if err := cmd.validateURL(cmd.MPSAddress); err != nil {
		return fmt.Errorf("invalid MPS address format: %w", err)
	}

	// Kong enforces this on the CLI; repeat it for callers that bypass Kong.
	// Run clears the existing CIRA configuration before installing the cert, so an
	// empty cert must be rejected here or a working CIRA setup is removed.
	if strings.TrimSpace(cmd.MPSCert) == "" {
		return ErrMPSCertRequired
	}

	// 2. Now call base validation (may prompt for AMT password). This happens only after critical args present.
	if err := cmd.ConfigureBaseCmd.Validate(); err != nil {
		return err
	}

	if !cmd.GenerateRandomPassword {
		// 3. Prompt for MPS password last (only if everything else is valid)
		if cmd.MPSPassword == "" {
			fmt.Print("MPS Password: ")

			password, err := utils.PR.ReadPassword()
			if err != nil {
				return fmt.Errorf("failed to read MPS password: %w", err)
			}

			cmd.MPSPassword = password
		}
	} else {
		// generate random mps password
		pwd, err := utils.GenerateRandomPassword(12)
		if err != nil {
			return fmt.Errorf("failed to generate random MPS password: %w", err)
		}

		cmd.MPSPassword = pwd
	}

	// 4. Set default environment detection if not provided
	if len(cmd.EnvironmentDetection) == 0 || cmd.EnvironmentDetection[0] == "" {
		cmd.EnvironmentDetection = []string{uuid.NewString() + ".com"}
		log.Info("Using generated environment detection string: ", cmd.EnvironmentDetection[0])
	}

	return nil
}

// Run executes the CIRA configuration command
func (cmd *CIRACmd) Run(ctx *commands.Context) error {
	// Ensure runtime initialization (password + WSMAN client)
	if err := cmd.EnsureRuntime(ctx); err != nil {
		return err
	}

	log.Info("Configuring CIRA (Cloud-Initiated Remote Access)...")

	// Validate that device is activated before configuring CIRA
	controlMode := cmd.GetControlMode()

	// Device must be activated (not in pre-provisioning state)
	if controlMode == 0 {
		log.Error(ErrDeviceNotActivated)

		return ErrDeviceNotActivated
	}

	// Add the trusted root certificate first: when the AMT certificate store is full the
	// command stops here and the existing CIRA configuration is still in place.
	err := cmd.addTrustedRoot()
	if err != nil {
		return err
	}

	// Clear existing CIRA configuration
	err = cmd.clearCIRA()
	if err != nil {
		return fmt.Errorf("failed to clear existing CIRA configuration: %w", err)
	}

	// Add MPS server
	_, err = cmd.WSMan.AddMPS(cmd.MPSPassword, cmd.MPSAddress, 4433)
	if err != nil {
		return fmt.Errorf("failed to add MPS server: %w", err)
	}

	log.Info("successfully added the mps server")

	// Get MPS Service Access Points
	results, err := cmd.WSMan.GetMPSSAP()
	if err != nil {
		return fmt.Errorf("failed to get MPS SAP: %w", err)
	}

	if len(results) < 1 {
		return errors.New("no MPS found")
	}

	// Add remote access policy rule for periodic
	_, err = cmd.WSMan.AddRemoteAccessPolicyRule(2, results[0].Name)
	if err != nil {
		return fmt.Errorf("failed to add periodic remote access policy rule: %w", err)
	}

	log.Info("successfully added the remote access policy rule for periodic")

	// Add remote access policy rule for user initiated
	_, err = cmd.WSMan.AddRemoteAccessPolicyRule(0, results[0].Name)
	if err != nil {
		return fmt.Errorf("failed to add user-initiated remote access policy rule: %w", err)
	}

	log.Info("successfully added the remote access policy rule for user initiated")

	// Get remote access policies
	results6, err := cmd.WSMan.GetRemoteAccessPolicies()
	if err != nil {
		return fmt.Errorf("failed to get remote access policies: %w", err)
	}

	// The two rules just added are expected back: periodic first, then user initiated.
	if len(results6) < 2 {
		return fmt.Errorf("failed to get remote access policies: expected 2 policies, got %d", len(results6))
	}

	// Configure MPS for user initiated policy
	_, err = cmd.WSMan.PutRemoteAccessPolicyAppliesToMPS(results6[1])
	if err != nil {
		return fmt.Errorf("failed to configure MPS for user-initiated policy: %w", err)
	}

	log.Info("successfully configured the configured mps for user initiated policy")

	// Configure MPS for periodic policy
	_, err = cmd.WSMan.PutRemoteAccessPolicyAppliesToMPS(results6[0])
	if err != nil {
		return fmt.Errorf("failed to configure MPS for periodic policy: %w", err)
	}

	log.Info("successfully configured the configured mps for periodic policy")

	// Request state change to enable CIRA
	_, err = cmd.WSMan.RequestStateChangeCIRA()
	if err != nil {
		return fmt.Errorf("failed to enable CIRA: %w", err)
	}

	log.Info("successfully enabled CIRA")

	// Configure environment detection settings
	results9, err := cmd.WSMan.GetEnvironmentDetectionSettings()
	if err != nil {
		return fmt.Errorf("failed to get environment detection settings: %w", err)
	}

	data := environmentdetection.EnvironmentDetectionSettingDataRequest{
		DetectionStrings:           cmd.EnvironmentDetection,
		ElementName:                results9.ElementName,
		InstanceID:                 results9.InstanceID,
		DetectionAlgorithm:         results9.DetectionAlgorithm,
		DetectionIPv6LocalPrefixes: results9.DetectionIPv6LocalPrefixes,
	}

	_, err = cmd.WSMan.PutEnvironmentDetectionSettings(data)
	if err != nil {
		return fmt.Errorf("failed to configure environment detection settings: %w", err)
	}

	log.Info("successfully configured environment detection settings for CIRA")

	log.Info("CIRA configuration completed successfully")

	return nil
}

// Helper methods for CIRA configuration

func (cmd *CIRACmd) validateURL(raw string) error {
	raw = strings.TrimSpace(raw)

	// If input contains scheme (http/https etc.) it's invalid for our purposes.
	if strings.Contains(raw, "://") {
		parsed, _ := url.Parse(raw)

		sch := ""
		if parsed != nil {
			sch = parsed.Scheme
		}

		return fmt.Errorf("scheme '%s' not allowed; provide host or IP only", sch)
	}

	// For uniform handling append dummy scheme for parsing host & optional port
	parsed, err := url.Parse("dummy://" + raw)
	if err != nil {
		return fmt.Errorf("parse error: %w", err)
	}

	host := parsed.Host
	if host == "" { // likely no scheme supplied; treat entire raw value as host
		host = raw
	}

	host = strings.Trim(host, "/")

	// Strip port if present
	if h, _, errSplit := net.SplitHostPort(host); errSplit == nil && h != "" { // had a port
		host = h
	}

	if host == "" { // Should not happen since caller checks for empty already
		return fmt.Errorf("host portion is empty")
	}

	// Accept valid IP addresses directly
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}

	// For domain names require at least one dot (reject single-label like 'invalid')
	if !strings.Contains(host, ".") {
		return fmt.Errorf("host '%s' must be a valid IP or multi-label domain", host)
	}

	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" {
			return fmt.Errorf("domain contains empty label")
		}

		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return fmt.Errorf("domain label '%s' cannot start or end with '-'", l)
		}

		for _, ch := range l {
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' {
				continue
			}

			return fmt.Errorf("invalid character '%c' in domain label '%s'", ch, l)
		}
	}

	return nil
}

const rootAlreadyExistsMsg = "Root Certificate already exists and must be removed before continuing"

// userRoot describes a user trusted root certificate in the AMT certificate store.
type userRoot struct {
	InstanceID string
	Subject    string
	Issuer     string
}

// selectRootToDelete lets the user choose one of the stored trusted roots (index into roots) or
// returns -1 to give up. It is a variable so tests can replace it; the default asks on the terminal
// and returns -1 when stdin is not a terminal.
var selectRootToDelete = func(roots []userRoot) int {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return -1
	}

	fmt.Fprint(os.Stderr, "Enter the number of the certificate to delete (empty to cancel): ")

	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return -1
	}

	n, convErr := strconv.Atoi(strings.TrimSpace(line))
	if convErr != nil || n < 1 || n > len(roots) {
		return -1
	}

	return n - 1
}

// userTrustedRoots lists the user trusted roots (not the read-only ones) that occupy the store.
func (cmd *CIRACmd) userTrustedRoots() ([]userRoot, error) {
	certs, err := cmd.WSMan.GetPublicKeyCerts()
	if err != nil {
		return nil, err
	}

	roots := []userRoot{}

	for _, c := range certs {
		if c.TrustedRootCertificate && !c.ReadOnlyCertificate {
			roots = append(roots, userRoot{InstanceID: c.InstanceID, Subject: c.Subject, Issuer: c.Issuer})
		}
	}

	return roots, nil
}

// addTrustedRoot adds the MPS root certificate. When AMT refuses it (typically return code 23, the
// certificate store is full) it lists the stored user roots and, with --deleteCert or an answer on the
// terminal, deletes one and tries again.
func (cmd *CIRACmd) addTrustedRoot() error {
	_, err := cmd.WSMan.AddTrustedRootCert(cmd.MPSCert)
	if err == nil {
		log.Info("successfully added the trusted root certificate")

		return nil
	}

	if err.Error() == rootAlreadyExistsMsg {
		log.Warn("Root Certificate already exists. Continuing with the existing certificate.")

		return nil
	}

	addErr := fmt.Errorf("failed to add trusted root certificate: %w", err)

	roots, listErr := cmd.userTrustedRoots()
	if listErr != nil || len(roots) == 0 {
		return addErr
	}

	log.Warnf("Adding the certificate failed. The AMT certificate store holds %d user trusted root certificate(s); the store may be full (return code 23).", len(roots))

	for i, r := range roots {
		log.Warnf("  %d) %s (issuer %s, instance ID %s)", i+1, r.Subject, r.Issuer, r.InstanceID)
	}

	victim := ""

	if cmd.DeleteCert != "" {
		for _, r := range roots {
			if r.InstanceID == cmd.DeleteCert {
				victim = r.InstanceID
			}
		}

		if victim == "" {
			return fmt.Errorf("%w; --deleteCert %q is not one of the stored user trusted roots", addErr, cmd.DeleteCert)
		}
	} else if idx := selectRootToDelete(roots); idx >= 0 {
		victim = roots[idx].InstanceID
	}

	if victim == "" {
		return fmt.Errorf("%w; the AMT certificate store holds %d user trusted root(s), the store may be full. Rerun with --deleteCert <instance ID> to delete one of them (see the list above)", addErr, len(roots))
	}

	log.Warnf("Deleting trusted root certificate %s", victim)

	if delErr := cmd.WSMan.DeletePublicCert(victim); delErr != nil {
		return fmt.Errorf("failed to delete certificate %s: %w", victim, delErr)
	}

	if _, err = cmd.WSMan.AddTrustedRootCert(cmd.MPSCert); err != nil && err.Error() != rootAlreadyExistsMsg {
		return fmt.Errorf("failed to add trusted root certificate after deleting %s: %w", victim, err)
	}

	log.Info("successfully added the trusted root certificate")

	return nil
}

func (cmd *CIRACmd) clearCIRA() error {
	rapResults, err := cmd.WSMan.GetRemoteAccessPolicies()
	if err != nil {
		return err
	}

	if len(rapResults) > 0 {
		err = cmd.WSMan.RemoveRemoteAccessPolicyRules()
		if err != nil {
			return err
		}
	}

	results, err := cmd.WSMan.GetMPSSAP()
	if err != nil {
		return err
	}

	for _, result := range results {
		err := cmd.WSMan.RemoveMPSSAP(result.Name)
		if err != nil {
			return err
		}
	}

	return nil
}
