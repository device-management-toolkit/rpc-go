/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package upid

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
)

// TEPPolicyOwnerCA is the last arc of 2.16.840.1.113741.1.2.5.10, required on an owner CA.
const TEPPolicyOwnerCA uint16 = 10

var (
	ErrTEPUnsupportedHash         = errors.New("unsupported TEP owner credential hash algorithm")
	ErrTEPOwnerCredentialNotFound = errors.New("no certificate in the chain matches the TEP owner credential")
	ErrTEPOwnerCAPolicyMissing    = errors.New("TEP owner credential CA certificate lacks the TEP owner CA policy")
)

func (h TEPHashAlgorithm) Sum(data []byte) ([]byte, error) {
	switch h.Algorithm() {
	case TEPHashSHA224:
		sum := sha256.Sum224(data)

		return sum[:], nil
	case TEPHashSHA256:
		sum := sha256.Sum256(data)

		return sum[:], nil
	case TEPHashSHA384:
		sum := sha512.Sum384(data)

		return sum[:], nil
	case TEPHashSHA512:
		sum := sha512.Sum512(data)

		return sum[:], nil
	case TEPHashNone:
	}

	return nil, fmt.Errorf("%w: %s", ErrTEPUnsupportedHash, h)
}

func (c *TEPOwnershipContext) OwnerCredentialCert(chain []*x509.Certificate) (*x509.Certificate, error) {
	credential := c.Credential()
	ownerPolicy := TEPOID{X: tepFeatureOIDArc, Y: TEPPolicyOwnerCA}.String()

	for _, cert := range chain {
		sum, err := c.HashAlgorithm.Sum(cert.Raw)
		if err != nil {
			return nil, err
		}

		if !bytes.Equal(sum, credential) {
			continue
		}

		if cert.IsCA && !hasCertificatePolicy(cert, ownerPolicy) {
			return cert, fmt.Errorf("%w %s: %s", ErrTEPOwnerCAPolicyMissing, ownerPolicy, cert.Subject)
		}

		return cert, nil
	}

	return nil, ErrTEPOwnerCredentialNotFound
}

func hasCertificatePolicy(cert *x509.Certificate, oid string) bool {
	for _, policy := range cert.Policies {
		if policy.String() == oid {
			return true
		}
	}

	return false
}
