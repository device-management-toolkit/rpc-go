/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeHTTPResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// fakeLocalManager scripts an lm.LocalMananger and counts every call that
// would reach the device.
type fakeLocalManager struct {
	data chan []byte

	initErrs    []error // one per Initialize call; nil once exhausted
	connectErrs []error // one per Connect call; nil once exhausted

	initCalls    int
	connectCalls int
	sendCalls    int
	closeCalls   int
}

func (f *fakeLocalManager) Initialize() error {
	f.initCalls++

	if f.initCalls > len(f.initErrs) {
		return nil
	}

	return f.initErrs[f.initCalls-1]
}

func (f *fakeLocalManager) Connect() error {
	f.connectCalls++

	if f.connectCalls > len(f.connectErrs) {
		return nil
	}

	return f.connectErrs[f.connectCalls-1]
}

func (f *fakeLocalManager) Listen() {}

func (f *fakeLocalManager) Send(_ []byte) error {
	f.sendCalls++
	f.data <- []byte(fakeHTTPResponse)

	return nil
}

func (f *fakeLocalManager) Close() error {
	f.closeCalls++

	return nil
}

// newFakeTransport builds a LocalTransport on the fake and runs the same
// initialize step the constructor does.
func newFakeTransport(fake *fakeLocalManager) *LocalTransport {
	fake.data = make(chan []byte, 1)

	transport := &LocalTransport{
		local:  fake,
		data:   fake.data,
		errors: make(chan error, 1),
	}

	_ = transport.initialize()

	return transport
}

func newTestRequest(t *testing.T) *http.Request {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://localhost:16992/wsman", strings.NewReader("<xml/>"))
	require.NoError(t, err)

	return req
}

func TestRoundTripReturnsTheInitializeError(t *testing.T) {
	initErr := fmt.Errorf("ConnectHeciClient: %w", heci.ErrDeviceNotInitialized)
	fake := &fakeLocalManager{initErrs: []error{initErr}}
	transport := newFakeTransport(fake)

	// Every call returns the original error and none reaches the device.
	for range 3 {
		resp, err := transport.RoundTrip(newTestRequest(t))
		if resp != nil {
			_ = resp.Body.Close()
		}

		assert.Nil(t, resp)
		assert.Same(t, initErr, err)
		assert.ErrorIs(t, err, heci.ErrDeviceNotInitialized)
	}

	assert.Equal(t, 1, fake.initCalls)
	assert.Zero(t, fake.connectCalls)
	assert.Zero(t, fake.sendCalls)
	assert.Zero(t, fake.closeCalls)
}

func TestRoundTripAfterSuccessfulInitialize(t *testing.T) {
	fake := &fakeLocalManager{}
	transport := newFakeTransport(fake)

	resp, err := transport.RoundTrip(newTestRequest(t))
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "ok", string(body))
	assert.Equal(t, 1, fake.initCalls)
	assert.Equal(t, 1, fake.connectCalls)
	assert.Equal(t, 1, fake.sendCalls)
}

func TestRoundTripRecoversAfterTransientError(t *testing.T) {
	// The first Connect hits a transient error; RoundTrip closes, initializes
	// again and the second attempt succeeds.
	fake := &fakeLocalManager{connectErrs: []error{io.ErrUnexpectedEOF}}
	transport := newFakeTransport(fake)

	resp, err := transport.RoundTrip(newTestRequest(t))
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 2, fake.initCalls)
	assert.Equal(t, 2, fake.connectCalls)
	assert.Equal(t, 1, fake.closeCalls)
	assert.NoError(t, transport.initErr)
}

func TestRoundTripKeepsAFailedReinitialize(t *testing.T) {
	reinitErr := errors.New("mei connect failed")
	fake := &fakeLocalManager{
		initErrs:    []error{nil, reinitErr},
		connectErrs: []error{io.ErrUnexpectedEOF},
	}
	transport := newFakeTransport(fake)

	resp, err := transport.RoundTrip(newTestRequest(t))
	if resp != nil {
		_ = resp.Body.Close()
	}

	assert.ErrorIs(t, err, reinitErr)

	// The device is closed now, so the next call reports why and stays off it.
	resp, err = transport.RoundTrip(newTestRequest(t))
	if resp != nil {
		_ = resp.Body.Close()
	}

	assert.Same(t, reinitErr, err)
	assert.Equal(t, 2, fake.initCalls)
	assert.Equal(t, 1, fake.connectCalls)
	assert.Zero(t, fake.sendCalls)
}

func TestInitializeClearsAnEarlierFailure(t *testing.T) {
	fake := &fakeLocalManager{initErrs: []error{errors.New("mei connect failed")}}
	transport := newFakeTransport(fake)

	require.Error(t, transport.initErr)
	require.NoError(t, transport.initialize())

	resp, err := transport.RoundTrip(newTestRequest(t))
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
}
