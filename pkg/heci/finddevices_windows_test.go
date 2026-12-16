//go:build windows

/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package heci

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

var (
	errVersionFailed = errors.New("version ioctl failed")
	errConnectFailed = errors.New("connect ioctl failed")
)

// fakeMEIHandle stands in for an opened MEI device; no test opens a real one.
const fakeMEIHandle windows.Handle = 0x1234

func TestConnectOpenedDevice(t *testing.T) {
	ok := func() error { return nil }
	failVersion := func() error { return errVersionFailed }
	failConnect := func() error { return errConnectFailed }

	tests := []struct {
		name       string
		steps      []func() error
		wantErr    error
		wantClosed []windows.Handle
		wantHandle windows.Handle
	}{
		{
			name: "both steps succeed", steps: []func() error{ok, ok},
			wantHandle: fakeMEIHandle,
		},
		{
			name: "version query fails", steps: []func() error{failVersion, ok},
			wantErr: errVersionFailed, wantClosed: []windows.Handle{fakeMEIHandle},
		},
		{
			name: "client connect fails", steps: []func() error{ok, failConnect},
			wantErr: errConnectFailed, wantClosed: []windows.Handle{fakeMEIHandle},
		},
	}

	for _, tt := range tests {
		tt := tt

		t.Run(tt.name, func(t *testing.T) {
			oldClose := closeMEIHandle

			t.Cleanup(func() { closeMEIHandle = oldClose })

			var closed []windows.Handle

			closeMEIHandle = func(h windows.Handle) error {
				closed = append(closed, h)

				return nil
			}

			h := &Driver{meiDevice: fakeMEIHandle}
			err := h.connectOpenedDevice(tt.steps...)

			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantClosed, closed)
			assert.Equal(t, tt.wantHandle, h.meiDevice)
		})
	}
}

func TestRetryBusyConnect(t *testing.T) {
	busy := fmt.Errorf("DeviceIoControl failed: %w", windows.ERROR_GEN_FAILURE)

	tests := []struct {
		name      string
		results   []error
		wantErr   error
		wantCalls int
	}{
		{name: "connects first time", results: []error{nil}, wantCalls: 1},
		{name: "busy then connects", results: []error{busy, busy, nil}, wantCalls: 3},
		{name: "other error is not retried", results: []error{errConnectFailed}, wantErr: errConnectFailed, wantCalls: 1},
		{name: "still busy after every attempt", wantErr: windows.ERROR_GEN_FAILURE, wantCalls: heciConnectAttempts},
	}

	oldBackoff := connectRetryBackoff

	t.Cleanup(func() { connectRetryBackoff = oldBackoff })

	connectRetryBackoff = 0

	for _, tt := range tests {
		tt := tt

		t.Run(tt.name, func(t *testing.T) {
			calls := 0

			err := retryBusyConnect(func() error {
				calls++

				// A case with no scripted results stays busy on every attempt.
				if calls > len(tt.results) {
					return busy
				}

				return tt.results[calls-1]
			})

			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestConnectOpenedDeviceStopsAtTheFailedStep(t *testing.T) {
	oldClose := closeMEIHandle

	t.Cleanup(func() { closeMEIHandle = oldClose })

	closeMEIHandle = func(windows.Handle) error { return errConnectFailed }

	secondRan := false

	h := &Driver{meiDevice: fakeMEIHandle}
	err := h.connectOpenedDevice(
		func() error { return errVersionFailed },
		func() error {
			secondRan = true

			return nil
		},
	)

	// A close failure is only logged, so the step's error is returned.
	assert.ErrorIs(t, err, errVersionFailed)
	assert.False(t, secondRan)
	assert.Equal(t, windows.Handle(0), h.meiDevice)
}

func TestSendAndReceiveNeedAnOpenDevice(t *testing.T) {
	for _, handle := range []windows.Handle{0, windows.InvalidHandle} {
		h := &Driver{meiDevice: handle}

		var done uint32

		_, err := h.SendMessage([]byte{0x01}, &done)
		assert.ErrorIs(t, err, ErrDeviceNotInitialized)

		_, err = h.ReceiveMessage(make([]byte, 1), &done)
		assert.ErrorIs(t, err, ErrDeviceNotInitialized)
	}
}
