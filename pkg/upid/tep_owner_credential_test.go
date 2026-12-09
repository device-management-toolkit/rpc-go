/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package upid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testOwnerChain returns a leaf and its issuing root CA. The root carries the
// TEP owner CA policy when ownerPolicy is set.
func testOwnerChain(t *testing.T, ownerPolicy bool) (leaf, root *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Owner Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	if ownerPolicy {
		oid, err := x509.ParseOID("2.16.840.1.113741.1.2.5.10")
		require.NoError(t, err)

		rootTemplate.Policies = []x509.OID{oid}
	}

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &key.PublicKey, key)
	require.NoError(t, err)

	root, err = x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Provisioning Leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	return leaf, root
}

// ownerContext returns a voucher context whose owner credential is the hash
// of der under alg.
func ownerContext(t *testing.T, alg TEPHashAlgorithm, der []byte) *TEPOwnershipContext {
	t.Helper()

	sum, err := alg.Sum(der)
	require.NoError(t, err)

	ctx := &TEPOwnershipContext{HashAlgorithm: alg}
	copy(ctx.OwnerCredentialHash[:], sum)

	return ctx
}

func TestTEPHashAlgorithmSum(t *testing.T) {
	data := []byte("owner credential")

	sum224 := sha256.Sum224(data)
	sum256 := sha256.Sum256(data)
	sum384 := sha512.Sum384(data)
	sum512 := sha512.Sum512(data)

	tests := []struct {
		alg  TEPHashAlgorithm
		want []byte
	}{
		{TEPHashSHA224, sum224[:]},
		{TEPHashSHA256, sum256[:]},
		{TEPHashSHA384, sum384[:]},
		{TEPHashSHA512, sum512[:]},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.alg.String(), func(t *testing.T) {
			got, err := tt.alg.Sum(data)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Len(t, got, tt.alg.Size())
		})
	}

	for _, alg := range []TEPHashAlgorithm{TEPHashNone, TEPHashAlgorithm(1), TEPHashAlgorithm(9)} {
		_, err := alg.Sum(data)
		require.ErrorIs(t, err, ErrTEPUnsupportedHash, "algorithm %d", alg)
	}
}

func TestOwnerCredentialCert(t *testing.T) {
	leaf, root := testOwnerChain(t, true)
	chain := []*x509.Certificate{leaf, root}

	t.Run("owner CA with the TEP policy", func(t *testing.T) {
		got, err := ownerContext(t, TEPHashSHA384, root.Raw).OwnerCredentialCert(chain)
		require.NoError(t, err)
		assert.Equal(t, root, got)
	})

	t.Run("leaf needs no policy", func(t *testing.T) {
		got, err := ownerContext(t, TEPHashSHA384, leaf.Raw).OwnerCredentialCert(chain)
		require.NoError(t, err)
		assert.Equal(t, leaf, got)
	})

	t.Run("SHA-256 credential", func(t *testing.T) {
		got, err := ownerContext(t, TEPHashSHA256, root.Raw).OwnerCredentialCert(chain)
		require.NoError(t, err)
		assert.Equal(t, root, got)
	})

	t.Run("credential of another certificate", func(t *testing.T) {
		otherLeaf, _ := testOwnerChain(t, true)

		got, err := ownerContext(t, TEPHashSHA384, otherLeaf.Raw).OwnerCredentialCert(chain)
		require.ErrorIs(t, err, ErrTEPOwnerCredentialNotFound)
		assert.Nil(t, got)
	})

	t.Run("same certificate hashed with another algorithm", func(t *testing.T) {
		ctx := ownerContext(t, TEPHashSHA384, root.Raw)
		ctx.HashAlgorithm = TEPHashSHA512

		_, err := ctx.OwnerCredentialCert(chain)
		require.ErrorIs(t, err, ErrTEPOwnerCredentialNotFound)
	})

	t.Run("owner CA without the TEP policy", func(t *testing.T) {
		plainLeaf, plainRoot := testOwnerChain(t, false)

		got, err := ownerContext(t, TEPHashSHA384, plainRoot.Raw).OwnerCredentialCert([]*x509.Certificate{plainLeaf, plainRoot})
		require.ErrorIs(t, err, ErrTEPOwnerCAPolicyMissing)
		assert.Equal(t, plainRoot, got)
		assert.ErrorContains(t, err, "2.16.840.1.113741.1.2.5.10")
		assert.ErrorContains(t, err, "CN=Owner Root CA")
	})

	t.Run("unsupported algorithm", func(t *testing.T) {
		ctx := &TEPOwnershipContext{HashAlgorithm: TEPHashNone}

		_, err := ctx.OwnerCredentialCert(chain)
		require.ErrorIs(t, err, ErrTEPUnsupportedHash)
	})

	t.Run("empty chain", func(t *testing.T) {
		_, err := ownerContext(t, TEPHashSHA384, root.Raw).OwnerCredentialCert(nil)
		require.ErrorIs(t, err, ErrTEPOwnerCredentialNotFound)
	})
}
