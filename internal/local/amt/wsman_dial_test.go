/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTLSServer starts a TLS server and returns its address and a pool that
// trusts its certificate. configure may adjust the server's TLS settings.
func newTLSServer(t *testing.T, configure func(*cryptotls.Config)) (string, *x509.CertPool) {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &cryptotls.Config{}

	if configure != nil {
		configure(server.TLS)
	}

	server.StartTLS()
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	return server.Listener.Addr().String(), pool
}

// newRawServer accepts TCP connections and hands each one to handle.
func newRawServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			handle(conn)
		}
	}()

	return listener.Addr().String()
}

// probeOnce runs probeLMS over dialLMSTLS and reports how many dials it made.
func probeOnce(t *testing.T, tlsConfig *cryptotls.Config, addr string, budget time.Duration) (net.Conn, int, error) {
	t.Helper()

	attempts := 0

	conn, err := probeLMS(func(ctx context.Context) (net.Conn, error) {
		attempts++

		return dialLMSTLS(ctx, tlsConfig, addr)
	}, time.Second, budget, 10*time.Millisecond)

	return conn, attempts, err
}

func TestDialLMSTLS_Connects(t *testing.T) {
	addr, pool := newTLSServer(t, nil)

	// No ServerName: the certificate is checked against the dialed host, as
	// tls.Dialer does.
	conn, attempts, err := probeOnce(t, &cryptotls.Config{RootCAs: pool}, addr, time.Second)
	require.NoError(t, err)

	defer conn.Close()

	assert.IsType(t, &cryptotls.Conn{}, conn)
	assert.Equal(t, 1, attempts)
}

func TestDialLMSTLS_RefusedMeansLMSDown(t *testing.T) {
	// Take a free port and close it, so nothing is listening.
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)

	addr := listener.Addr().String()

	require.NoError(t, listener.Close())

	conn, attempts, err := probeOnce(t, &cryptotls.Config{}, addr, time.Second)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Equal(t, 1, attempts)
	assert.NotErrorIs(t, err, errLMSHandshakeFailed, "a refused connect must still fall back to HECI")
	assert.NotErrorIs(t, err, errLMSUpButUnready)
}

func TestDialLMSTLS_HandshakeFailureMeansLMSUp(t *testing.T) {
	tlsAlertAddr, pool := newTLSServer(t, func(cfg *cryptotls.Config) { cfg.MinVersion = cryptotls.VersionTLS13 })

	nonTLSAddr := newRawServer(t, func(conn net.Conn) {
		defer conn.Close()

		_, _ = conn.Read(make([]byte, 4096))
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})

	tests := []struct {
		name      string
		addr      string
		tlsConfig *cryptotls.Config
	}{
		{"TLS alert", tlsAlertAddr, &cryptotls.Config{RootCAs: pool, MaxVersion: cryptotls.VersionTLS12}},
		{"non-TLS reply", nonTLSAddr, &cryptotls.Config{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, attempts, err := probeOnce(t, tt.tlsConfig, tt.addr, time.Second)

			require.Error(t, err)
			assert.Nil(t, conn)
			assert.ErrorIs(t, err, errLMSHandshakeFailed, "LMS answered, so the caller must stay off HECI")
			assert.Equal(t, 1, attempts, "waiting does not clear this, so it is not retried")
		})
	}
}

func TestDialLMSTLS_DroppedHandshakeIsRetried(t *testing.T) {
	// LMS restarting: it accepts, reads the hello and closes.
	addr := newRawServer(t, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 4096))
		_ = conn.Close()
	})

	// One dial: the drop is a handshake failure that probeLMS retries.
	_, err := dialLMSTLS(context.Background(), &cryptotls.Config{}, addr)

	require.ErrorIs(t, err, errLMSHandshakeFailed)
	assert.True(t, lmsUpButUnready(err))

	// Retried until the budget runs out, and still never falls back to HECI.
	// The last attempt is cut to what is left of the budget, so it may end in
	// a timeout instead of the drop.
	conn, attempts, err := probeOnce(t, &cryptotls.Config{}, addr, 100*time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Greater(t, attempts, 1)
	assert.ErrorIs(t, err, errLMSUpButUnready)
}

func TestDialLMSTLS_RejectedCertificateIsNotWrapped(t *testing.T) {
	addr, _ := newTLSServer(t, nil)

	conn, attempts, err := probeOnce(t, &cryptotls.Config{}, addr, time.Second)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Equal(t, 1, attempts)
	assert.True(t, isCertVerificationError(err), "SetupWsmanClient reports this as ErrAMTCertNotVerified")
	assert.NotErrorIs(t, err, errLMSHandshakeFailed)
}
