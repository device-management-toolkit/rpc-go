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

// TEPPolicyOwnerCA is the certificate policy arc (2.16.840.1.113741.1.2.5.10)
// that a CA certificate must carry to be accepted as an owner credential. It
// keeps an industry CA from being used as one.
const TEPPolicyOwnerCA uint16 = 10

var (
	// ErrTEPUnsupportedHash is returned when an owner credential hash
	// algorithm is none or unknown.
	ErrTEPUnsupportedHash = errors.New("unsupported TEP owner credential hash algorithm")
	// ErrTEPOwnerCredentialNotFound is returned when no certificate in a chain
	// hashes to the owner credential.
	ErrTEPOwnerCredentialNotFound = errors.New("no certificate in the chain matches the TEP owner credential")
	// ErrTEPOwnerCAPolicyMissing is returned when the certificate that matches
	// the owner credential is a CA without the TEP owner CA policy.
	ErrTEPOwnerCAPolicyMissing = errors.New("TEP owner credential CA certificate lacks the TEP owner CA policy")
)

// Sum returns the digest of data under h. It returns ErrTEPUnsupportedHash
// for TEPHashNone and unknown algorithms.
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
		// A voucher version 2.0 PolicyConfig is not a hash.
	}

	return nil, fmt.Errorf("%w: %s", ErrTEPUnsupportedHash, h)
}

// OwnerCredentialCert returns the certificate in chain whose hash is the
// voucher's owner credential, checked the way CSME features check it during
// provisioning: any certificate in the chain may match, and a matching CA
// certificate must carry the TEP owner CA policy. When that policy is
// missing it returns the certificate with ErrTEPOwnerCAPolicyMissing.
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

// hasCertificatePolicy reports whether cert's certificate policies extension
// includes the policy OID.
func hasCertificatePolicy(cert *x509.Certificate, oid string) bool {
	for _, policy := range cert.Policies {
		if policy.String() == oid {
			return true
		}
	}

	return false
}
