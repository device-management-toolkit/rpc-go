/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package profile

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProfileFetcherFetchDataSendsTenantHeader(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		require.Equal(t, "Bearer test-token", request.Header.Get("Authorization"))
		require.Equal(t, "tenant-a", request.Header.Get("x-tenant-id"))

		_, _ = writer.Write([]byte("profile"))
	}))
	t.Cleanup(server.Close)

	fetcher := &ProfileFetcher{TenantID: "tenant-a"}
	body, err := fetcher.fetchData(server.URL, "test-token")
	require.NoError(t, err)
	require.Equal(t, []byte("profile"), body)
}

func TestAuthenticateReportsRejectedCredentialsNotFallbackHTML(t *testing.T) {
	var fallbackHit bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/authorize" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))

			return
		}

		fallbackHit = true

		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	f := &ProfileFetcher{URL: srv.URL + "/x", Username: "admin", Password: "bad", SkipCertCheck: true}

	_, err := f.authenticate()
	require.Error(t, err)

	var rejected *credentialsRejectedError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, http.StatusUnauthorized, rejected.status)
	require.Contains(t, err.Error(), "401")
	require.NotContains(t, err.Error(), "invalid character")
	require.False(t, fallbackHit, "fallback endpoint should not be tried after a 401")
}

func TestAuthenticateListsAllEndpointErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	f := &ProfileFetcher{URL: srv.URL + "/x", Username: "admin", Password: "p", SkipCertCheck: true}

	_, err := f.authenticate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "/api/v1/authorize")
	require.Contains(t, err.Error(), "/mps/login/api/v1/authorize")
	require.Contains(t, err.Error(), "not a login API")
}

func TestAuthenticateForbiddenStopsWithoutFallback(t *testing.T) {
	var fallbackHit bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/authorize" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))

			return
		}

		fallbackHit = true

		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	f := &ProfileFetcher{URL: srv.URL + "/x", Username: "admin", Password: "p", SkipCertCheck: true}

	_, err := f.authenticate()
	require.Error(t, err)

	var rejected *credentialsRejectedError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, http.StatusForbidden, rejected.status)
	require.Contains(t, err.Error(), "403")
	require.False(t, fallbackHit, "fallback endpoint should not be tried after a 403")
}

func TestAuthenticateBodyReadErrorIsNotReportedAsRejection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Declare more bytes than are sent so the client read fails mid-body.
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"err`))
	}))
	defer srv.Close()

	f := &ProfileFetcher{URL: srv.URL + "/x", Username: "admin", Password: "p", SkipCertCheck: true}

	_, err := f.authenticate()
	require.Error(t, err)

	var rejected *credentialsRejectedError
	require.NotErrorAs(t, err, &rejected)
	require.Contains(t, err.Error(), "failed to read response")
}
