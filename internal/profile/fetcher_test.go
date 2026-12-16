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

func TestProfileFetcherEmptyTokenMeansAuthenticationNotRequired(t *testing.T) {
	loginRequests := 0
	fallbackRequests := 0

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/authorize":
			loginRequests++

			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"token":""}`))
		case "/mps/login/api/v1/authorize":
			fallbackRequests++

			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"token":"unexpected"}`))
		case "/profile":
			require.Empty(t, request.Header.Get("Authorization"))
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(server.Close)

	fetcher := &ProfileFetcher{
		URL:      server.URL + "/profile",
		Username: "admin",
		Password: "anything",
	}

	_, err := fetcher.FetchProfile()
	require.NoError(t, err)
	require.Equal(t, 1, loginRequests)
	require.Zero(t, fallbackRequests)
}

func TestProfileFetcherValidTokenIsStillReturned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"token":"test-token"}`))
	}))
	t.Cleanup(server.Close)

	fetcher := &ProfileFetcher{
		URL:      server.URL + "/profile",
		Username: "admin",
		Password: "password",
	}

	token, err := fetcher.authenticate()
	require.NoError(t, err)
	require.Equal(t, "test-token", token)
}

func TestProfileFetcherAuthenticationResponseFieldPrecedence(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantToken string
		wantErr   string
	}{
		{
			name:      "empty token with JWT",
			body:      `{"token":"","jwt":"jwt-token"}`,
			wantToken: "jwt-token",
		},
		{
			name:      "empty token with JWTToken",
			body:      `{"token":"","jwtToken":"jwt-token-2"}`,
			wantToken: "jwt-token-2",
		},
		{
			name:      "explicit empty token",
			body:      `{"token":""}`,
			wantToken: "",
		},
		{
			name:    "missing token fields",
			body:    `{}`,
			wantErr: "no token found in authentication response",
		},
		{
			name:    "null token",
			body:    `{"token":null}`,
			wantErr: "no token found in authentication response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				_, _ = writer.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)

			fetcher := &ProfileFetcher{}
			token, err := fetcher.tryAuthenticate(server.URL, []byte(`{}`))

			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.wantToken, token)
		})
	}
}

func TestProfileFetcherGetTokenResolvesEmptyTokenOnce(t *testing.T) {
	loginRequests := 0

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		loginRequests++

		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"token":""}`))
	}))
	t.Cleanup(server.Close)

	fetcher := &ProfileFetcher{
		URL:      server.URL + "/profile",
		Username: "admin",
		Password: "anything",
	}

	first, err := fetcher.GetToken()
	require.NoError(t, err)
	require.Empty(t, first)

	second, err := fetcher.GetToken()
	require.NoError(t, err)
	require.Empty(t, second)
	require.Equal(t, 1, loginRequests)
}

func TestAuthenticateReturnsEmptyTokenWhenAuthDisabled(t *testing.T) {
	var fallbackHit bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/authorize" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":""}`))

			return
		}

		fallbackHit = true

		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	token, err := Authenticate(srv.URL, "admin", "anything", "/api/v1/authorize", true, 0)
	require.NoError(t, err)
	require.Empty(t, token)
	require.False(t, fallbackHit)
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
