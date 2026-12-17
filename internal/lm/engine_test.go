/*********************************************************************
 * Copyright (c) Intel Corporation 2022
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package lm

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/pthi"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
)

func diagnosticsLogHook(t *testing.T) *logtest.Hook {
	t.Helper()

	logger := log.StandardLogger()
	previousLevel := logger.GetLevel()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	logger.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		logger.SetLevel(previousLevel)
		logger.ReplaceHooks(previousHooks)
	})

	return logtest.NewGlobal()
}

func diagnosticEntries(hook *logtest.Hook, field string) []*log.Entry {
	var entries []*log.Entry

	for _, entry := range hook.AllEntries() {
		if _, ok := entry.Data[field]; ok {
			entries = append(entries, entry)
		}
	}

	return entries
}

func TestLMEDiagnosticsRoundSummary(t *testing.T) {
	hook := diagnosticsLogHook(t)
	connection := &LMEConnection{Command: pthi.Command{Heci: &capturingHECIMock{}}}
	connection.BeginRound(5, true)

	confirmation := []byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}
	for _, value := range []uint32{2, 7, 4} {
		confirmation = binary.BigEndian.AppendUint32(confirmation, value)
	}

	connection.observeAPF("receive", confirmation)
	assert.NoError(t, connection.sendAPF(apf.BuildChannelDataBytes(7, []byte("secret"))))
	connection.observeAPF("receive", apf.BuildChannelDataBytes(2, []byte("reply")))
	connection.ObserveForward()
	connection.observeHECIError(heci.ErrDeviceReinitialized)
	connection.ObserveWait("listener_stop", time.Now())
	connection.FinishRound("closeWait")
	connection.logSummary()

	entries := diagnosticEntries(hook, "lme_perf")
	assert.Len(t, entries, 4)

	if len(entries) != 4 {
		return
	}

	assert.Equal(t, "channel_open_result", entries[0].Data["lme_perf"])
	assert.Contains(t, entries[0].Data, "timestamp")
	assert.Equal(t, uint32(2), entries[0].Data["recipient_channel"])

	round := entries[2].Data
	assert.Equal(t, "closeWait", round["exit_reason"])
	assert.Equal(t, uint64(5), round["response_bytes"])

	for _, field := range []string{"heci_write_ms", "first_byte_ms", "last_chunk_ms", "forwarded_ms", "duration_ms"} {
		assert.Contains(t, round, field)
	}

	counts, ok := entries[3].Data["counts"].(map[string]uint64)
	assert.True(t, ok)

	for _, name := range []string{"rounds", "client_hellos", "beyond_tx_window", "device_reinitializations", "exit_closeWait", "listener_stop"} {
		assert.Equal(t, uint64(1), counts[name], name)
	}

	connection.BeginRound(0, false)
	assert.True(t, connection.diagnostics.firstByte.IsZero())
	assert.Zero(t, connection.diagnostics.responseBytes)
	assert.Equal(t, uint64(2), connection.diagnostics.round)
}

func TestLMEDiagnosticsTraceGate(t *testing.T) {
	hook := diagnosticsLogHook(t)
	for _, flag := range []string{"", "0", "true", "1"} {
		t.Run("flag="+flag, func(t *testing.T) {
			t.Setenv("RPC_LME_APF_TRACE", flag)
			hook.Reset()

			connection := NewLMEConnection(nil, nil, nil)
			connection.observeAPF("receive", apf.BuildChannelDataBytes(2, []byte("secret")))

			assert.Equal(t, uint64(1), connection.diagnostics.counts["receive_frames"])
			assert.Equal(t, uint64(6), connection.diagnostics.responseBytes)

			entries := diagnosticEntries(hook, "lme_apf")
			if flag != "1" {
				assert.Empty(t, entries)

				return
			}

			assert.Len(t, entries, 1)

			if len(entries) == 1 {
				assert.Contains(t, entries[0].Data, "timestamp")
				assert.Equal(t, uint32(6), entries[0].Data["payload_bytes"])
				assert.NotContains(t, entries[0].Data, "payload")
				assert.NotContains(t, entries[0].Data, "data")
			}
		})
	}
}

func TestLMEDiagnosticsCountersWithoutDebugLogging(t *testing.T) {
	hook := diagnosticsLogHook(t)

	log.SetLevel(log.InfoLevel)

	connection := &LMEConnection{}
	connection.diagnostics.trace = true

	confirmation := []byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}
	for _, value := range []uint32{2, 7, 4} {
		confirmation = binary.BigEndian.AppendUint32(confirmation, value)
	}

	connection.observeAPF("receive", confirmation)
	connection.observeAPF("receive", apf.BuildChannelDataBytes(2, []byte("reply")))
	assert.Empty(t, hook.AllEntries())
	assert.Equal(t, uint64(2), connection.diagnostics.counts["receive_frames"])
	assert.Equal(t, uint64(1), connection.diagnostics.counts["channel_confirmations"])
	assert.Equal(t, uint64(5), connection.diagnostics.responseBytes)
}

func TestLMEDiagnosticsConcurrent(t *testing.T) {
	connection := &LMEConnection{}

	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 20 {
				connection.observeAPF("receive", []byte{apf.APF_KEEPALIVE_REPLY})
				connection.ObserveWait("concurrent", time.Now())
			}
		})
	}

	workers.Wait()
	assert.Equal(t, uint64(80), connection.diagnostics.counts["receive_frames"])
	assert.Equal(t, uint64(80), connection.diagnostics.counts["concurrent"])
}

func TestAPFTraceControlFrames(t *testing.T) {
	open := apf.ChannelOpenPort(2, 16993)
	fields := apfTraceFields("send", open.Bytes())
	assert.Equal(t, uint32(2), fields["sender_channel"])
	assert.Equal(t, uint32(4096), fields["initial_window"])
	assert.Equal(t, uint32(16993), fields["port"])

	for _, request := range []string{"tcpip-forward", "cancel-tcpip-forward"} {
		frame := []byte{apf.APF_GLOBAL_REQUEST}
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(request)))
		frame = append(frame, request...)
		frame = append(frame, 1)
		frame = binary.BigEndian.AppendUint32(frame, 0)
		frame = binary.BigEndian.AppendUint32(frame, 16993)
		fields := apfTraceFields("receive", frame)
		assert.Equal(t, request, fields["request"])
		assert.Equal(t, uint32(16993), fields["port"])

		for length := range frame {
			assert.NotPanics(t, func() { apfTraceFields("receive", frame[:length]) })
		}
	}

	disconnect := binary.BigEndian.AppendUint32([]byte{apf.APF_DISCONNECT}, 11)
	assert.Equal(t, uint32(11), apfTraceFields("receive", disconnect)["reason_code"])
}

func TestAPFTraceFields(t *testing.T) {
	frame := []byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}
	frame = binary.BigEndian.AppendUint32(frame, 2)
	frame = binary.BigEndian.AppendUint32(frame, 7)
	frame = binary.BigEndian.AppendUint32(frame, 4096)
	fields := apfTraceFields("receive", frame)
	assert.Equal(t, uint32(2), fields["recipient_channel"])
	assert.Equal(t, uint32(7), fields["sender_channel"])
	assert.Equal(t, uint32(4096), fields["initial_window"])

	for length := range frame {
		assert.NotPanics(t, func() { apfTraceFields("receive", frame[:length]) })
	}

	frame[0] = apf.APF_CHANNEL_DATA
	fields = apfTraceFields("send", frame)
	assert.Equal(t, uint32(7), fields["payload_bytes"])
	assert.NotContains(t, fields, "payload")
	assert.NotContains(t, fields, "initial_window")

	frame[0] = apf.APF_CHANNEL_OPEN_FAILURE
	assert.Equal(t, uint32(7), apfTraceFields("receive", frame)["reason_code"])
	frame[0] = apf.APF_CHANNEL_WINDOW_ADJUST
	assert.Equal(t, uint32(7), apfTraceFields("receive", frame)["window_increment"])
}

type MockHECICommands struct{}

var (
	message          []byte
	sendBytesWritten int
	sendError        error
	initError        error
	bufferSize       uint32
)

func resetMock() {
	message = []byte{}
	sendBytesWritten = 12
	sendError = nil
	initError = nil
	bufferSize = 5120
}

func (c *MockHECICommands) Init(useLME, useWD bool) error { return initError }
func (c *MockHECICommands) InitHOTHAM() error             { return initError }
func (c *MockHECICommands) GetBufferSize() uint32         { return bufferSize } // MaxMessageLength
func (c *MockHECICommands) SendMessage(buffer []byte, done *uint32) (bytesWritten int, err error) {
	return sendBytesWritten, sendError
}

func (c *MockHECICommands) ReceiveMessage(buffer []byte, done *uint32) (bytesRead int, err error) {
	for i := 0; i < len(message) && i < len(buffer); i++ {
		buffer[i] = message[i]
	}

	return len(message), nil
}

// queuedHECIMock is an instance-scoped heci.Interface fake used by channel-lifecycle
// tests. Unlike MockHECICommands, it doesn't share state across goroutines or tests:
// ReceiveMessage pulls one frame per call from queue, and SendMessage reports the
// payload length back so pthi.Command.Send doesn't see a byteswritten mismatch.
type queuedHECIMock struct {
	queue chan []byte
	// onSend, when set, runs synchronously inside SendMessage. Connect uses
	// pthi.Command.Send, which calls this directly, so tests can observe or
	// interleave logic at the exact moment a frame is sent.
	onSend func()
}

func newQueuedHECIMock(buffer int) *queuedHECIMock {
	return &queuedHECIMock{queue: make(chan []byte, buffer)}
}

func (m *queuedHECIMock) Init(useLME, useWD bool) error       { return nil }
func (m *queuedHECIMock) InitHOTHAM() error                   { return nil }
func (m *queuedHECIMock) InitWithGUID(guid interface{}) error { return nil }
func (m *queuedHECIMock) GetBufferSize() uint32               { return 5120 }
func (m *queuedHECIMock) SendMessage(buffer []byte, done *uint32) (int, error) {
	if m.onSend != nil {
		m.onSend()
	}

	return len(buffer), nil
}

func (m *queuedHECIMock) ReceiveMessage(buffer []byte, done *uint32) (int, error) {
	frame, ok := <-m.queue
	if !ok {
		return 0, nil
	}

	return copy(buffer, frame), nil
}

func (m *queuedHECIMock) Close()                                {}
func (c *MockHECICommands) InitWithGUID(guid interface{}) error { return initError }
func (c *MockHECICommands) Close()                              {}

var pthiVar pthi.Command

func init() {
	pthiVar = pthi.Command{}
	pthiVar.Heci = &MockHECICommands{}
}

func Test_NewLMEConnection(t *testing.T) {
	resetMock()

	lmDataChannel := make(chan []byte)
	lmErrorChannel := make(chan error)
	wg := &sync.WaitGroup{}
	lme := NewLMEConnection(lmDataChannel, lmErrorChannel, wg)
	assert.Equal(t, lmDataChannel, lme.Session.DataBuffer)
	assert.Equal(t, lmErrorChannel, lme.Session.ErrorBuffer)
}

func Test_apfInitHandler_allExpectedSeen_MatchingPairsOnly(t *testing.T) {
	h := &apfInitHandler{seenPorts: map[uint32]bool{}}

	assert.False(t, h.allExpectedSeen())

	h.seenPorts[16992] = true
	h.seenPorts[664] = true
	assert.False(t, h.allExpectedSeen(), "mixed management/redirection pair must not be treated as ready")

	h.seenPorts[623] = true
	assert.True(t, h.allExpectedSeen(), "non-TLS pair should be ready")

	h = &apfInitHandler{seenPorts: map[uint32]bool{}}
	h.seenPorts[16993] = true
	h.seenPorts[664] = true
	assert.True(t, h.allExpectedSeen(), "TLS-enforced pair should be ready")
}

func TestLMEConnection_Initialize(t *testing.T) {
	resetMock()

	testError := errors.New("test error")

	tests := []struct {
		name         string
		sendNumBytes int
		sendErr      error
		initErr      error
		wantErr      bool
	}{
		{
			name:         "Normal",
			sendNumBytes: 93,
			sendErr:      nil,
			initErr:      nil,
			wantErr:      false,
		},
		{
			name:         "ExpectedFailureOnOpen",
			sendNumBytes: 93,
			sendErr:      nil,
			initErr:      testError,
			wantErr:      true,
		},
		{
			name:         "ExpectedFailureOnExecute",
			sendNumBytes: 93,
			sendErr:      testError,
			initErr:      nil,
			wantErr:      true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sendBytesWritten = tt.sendNumBytes
			sendError = tt.sendErr
			initError = tt.initErr

			lme := &LMEConnection{
				Command: pthiVar,
				Session: &apf.Session{
					WaitGroup: &sync.WaitGroup{},
				},
				ourChannel: 1,
			}
			if err := lme.Initialize(); (err != nil) != tt.wantErr {
				t.Errorf("LMEConnection.Initialize() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_Send(t *testing.T) {
	resetMock()

	sendBytesWritten = 14

	lme := &LMEConnection{
		Command: pthiVar,
		Session: &apf.Session{
			WaitGroup: &sync.WaitGroup{},
		}, ourChannel: 1,
	}
	data := []byte("hello")
	err := lme.Send(data)
	assert.NoError(t, err)
}

func Test_Connect(t *testing.T) {
	resetMock()

	sendBytesWritten = 54
	lme := &LMEConnection{
		Command: pthiVar,
		Session: &apf.Session{
			WaitGroup: &sync.WaitGroup{},
		},
		ourChannel: 1,
	}
	err := lme.Connect()
	assert.NoError(t, err)
}

func Test_Connect_With_Error(t *testing.T) {
	resetMock()

	sendError = errors.New("no such device")
	sendBytesWritten = 54
	lme := &LMEConnection{
		Command: pthiVar,
		Session: &apf.Session{
			WaitGroup: &sync.WaitGroup{},
		},
		ourChannel: 1,
	}
	err := lme.Connect()
	assert.Error(t, err)
}

func Test_Listen(t *testing.T) {
	resetMock()

	lmDataChannel := make(chan []byte)
	lmErrorChannel := make(chan error)

	lme := &LMEConnection{
		Command: pthiVar,
		Session: &apf.Session{
			DataBuffer:  lmDataChannel,
			ErrorBuffer: lmErrorChannel,
			Status:      make(chan bool),
			WaitGroup:   &sync.WaitGroup{},
		},
		ourChannel: 1,
	}
	message = []byte{0x94, 0x01}

	defer lme.Close()

	go lme.Listen()
}

func Test_Close(t *testing.T) {
	resetMock()

	lme := &LMEConnection{
		Command:    pthiVar,
		Session:    &apf.Session{},
		ourChannel: 1,
	}
	err := lme.Close()
	assert.NoError(t, err)
}

func Test_CloseWithChannel(t *testing.T) {
	resetMock()

	lmDataChannel := make(chan []byte)
	lmErrorChannel := make(chan error)

	lme := &LMEConnection{
		Command: pthiVar,
		Session: &apf.Session{
			DataBuffer:  lmDataChannel,
			ErrorBuffer: lmErrorChannel,
			Status:      make(chan bool),
		},
		ourChannel: 1,
	}
	err := lme.Close()
	assert.NoError(t, err)
}

// newLMEWithQueuedHECI builds an LMEConnection wired to an instance-scoped HECI
// mock so channel-lifecycle tests don't contend with other tests' goroutines on
// shared package state.
func newLMEWithQueuedHECI(handshakeConfirmed bool) (*LMEConnection, *queuedHECIMock) {
	mock := newQueuedHECIMock(4)

	return &LMEConnection{
		Command: pthi.Command{Heci: mock},
		Session: &apf.Session{
			DataBuffer:         make(chan []byte, 1),
			ErrorBuffer:        make(chan error, 1),
			Status:             make(chan bool, 1),
			WaitGroup:          &sync.WaitGroup{},
			HandshakeConfirmed: handshakeConfirmed,
			RecipientChannel:   1,
		},
		ourChannel: 1,
	}, mock
}

// Test_Listen_CloseExitsWhenHandshakeConfirmed verifies a CHANNEL_CLOSE received
// after the APF handshake terminates Listen. This is the normal teardown path.
func Test_Listen_CloseExitsWhenHandshakeConfirmed(t *testing.T) {
	lme, mock := newLMEWithQueuedHECI(true)

	done := make(chan struct{})

	go func() {
		lme.Listen()
		close(done)
	}()

	mock.queue <- apf.BuildChannelCloseBytes(1)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Listen did not exit after CHANNEL_CLOSE with HandshakeConfirmed=true")
	}

	close(mock.queue)
}

// Test_Listen_StaleChannelCloseIgnoredWhenConfirmed verifies that a CHANNEL_CLOSE
// for a channel other than our active one (e.g. a stale RecipientChannel 0 close
// replayed by AMT after an MEI reinit) does NOT terminate Listen even when the
// handshake is confirmed. Our channel is still live and about to deliver its
// response; exiting here would drop it and force a needless re-handshake. An
// OPEN_FAILURE is fed afterwards as an unambiguous exit signal to prove Listen
// kept running past the stale close.
func Test_Listen_StaleChannelCloseIgnoredWhenConfirmed(t *testing.T) {
	lme, mock := newLMEWithQueuedHECI(true)

	// ProcessChannelOpenFailure calls Done() on the WaitGroup, so pre-add to
	// balance the counter (mirrors what Connect() does in production).
	lme.Session.WaitGroup.Add(1)

	done := make(chan struct{})

	go func() {
		lme.Listen()
		close(done)
	}()

	// Stale CLOSE for channel 0 while our active channel is 1. Listen must NOT exit.
	mock.queue <- apf.BuildChannelCloseBytes(0)

	select {
	case <-done:
		t.Fatal("Listen exited on stale CHANNEL_CLOSE for a non-active channel")
	case <-time.After(100 * time.Millisecond):
	}

	// OPEN_FAILURE: 17 bytes big-endian — type(1) + recipient(4) + reason(4) + reserved(4) + reserved2(4).
	openFailure := make([]byte, 17)

	openFailure[0] = apf.APF_CHANNEL_OPEN_FAILURE
	mock.queue <- openFailure

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Listen did not exit after OPEN_FAILURE following the ignored stale close")
	}

	close(mock.queue)
}

// Test_Listen_StaleCloseIgnoredUntilOpenFailure verifies that a CHANNEL_CLOSE
// arriving before OPEN_CONFIRMATION (i.e., a stale close from a previous channel)
// does NOT terminate Listen. This is the bug the HandshakeConfirmed gate fixed:
// exiting on a stale CLOSE would orphan the current transaction's reader.
// OPEN_FAILURE is then used as an unambiguous exit signal to confirm Listen is
// still running after the ignored CLOSE.
func Test_Listen_StaleCloseIgnoredUntilOpenFailure(t *testing.T) {
	lme, mock := newLMEWithQueuedHECI(false)

	// ProcessChannelOpenFailure calls Done() on the WaitGroup, so pre-add to
	// balance the counter (mirrors what Connect() does in production).
	lme.Session.WaitGroup.Add(1)

	done := make(chan struct{})

	go func() {
		lme.Listen()
		close(done)
	}()

	// Feed a stale CLOSE first. Listen must NOT exit.
	mock.queue <- apf.BuildChannelCloseBytes(1)

	select {
	case <-done:
		t.Fatal("Listen exited on CHANNEL_CLOSE while HandshakeConfirmed=false (stale CLOSE should be ignored)")
	case <-time.After(100 * time.Millisecond):
	}

	// OPEN_FAILURE: 17 bytes big-endian — type(1) + recipient(4) + reason(4) + reserved(4) + reserved2(4).
	openFailure := make([]byte, 17)
	openFailure[0] = apf.APF_CHANNEL_OPEN_FAILURE
	openFailure[4] = 0x01 // recipient channel = 1

	mock.queue <- openFailure

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Listen did not exit after CHANNEL_OPEN_FAILURE")
	}

	close(mock.queue)
}

// Test_Connect_WaitGroupManagement covers the #1398 ordering regression by
// triggering Done() during Send; Add must already be in place.
func Test_Connect_WaitGroupManagement(t *testing.T) {
	resetMock()

	lmDataChannel := make(chan []byte, 1)
	lmErrorChannel := make(chan error, 1)
	wg := &sync.WaitGroup{}
	lme := NewLMEConnection(lmDataChannel, lmErrorChannel, wg)

	mock := newQueuedHECIMock(1)
	mock.onSend = func() {
		lme.Session.WaitGroup.Done()
	}
	lme.Command.Heci = mock

	assert.NotPanics(t, func() {
		err := lme.Connect()
		assert.NoError(t, err)
	})

	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("WaitGroup counter not balanced after Connect")
	}
}

// capturingHECIMock records every frame handed to SendMessage so channel-close
// tests can assert on the exact bytes rpc-go puts on the wire.
type capturingHECIMock struct {
	sent    [][]byte
	sendErr error
}

func (m *capturingHECIMock) Init(useLME, useWD bool) error       { return nil }
func (m *capturingHECIMock) InitHOTHAM() error                   { return nil }
func (m *capturingHECIMock) InitWithGUID(guid interface{}) error { return nil }
func (m *capturingHECIMock) GetBufferSize() uint32               { return 5120 }
func (m *capturingHECIMock) Close()                              {}

func (m *capturingHECIMock) SendMessage(buffer []byte, done *uint32) (int, error) {
	if m.sendErr != nil {
		return 0, m.sendErr
	}

	m.sent = append(m.sent, append([]byte(nil), buffer...))

	return len(buffer), nil
}

func (m *capturingHECIMock) ReceiveMessage(buffer []byte, done *uint32) (int, error) {
	return 0, nil
}

// newCloseChannelFixture builds an LMEConnection whose session looks like a
// confirmed tunnel channel: AMT's sender channel is 6 and the stream buffer is
// live (i.e. AMT has NOT closed us), which is the state a superseding TLS
// session abandons.
func newCloseChannelFixture() (*LMEConnection, *capturingHECIMock) {
	mock := &capturingHECIMock{}
	lme := &LMEConnection{
		Command: pthi.Command{Heci: mock},
		Session: &apf.Session{
			SenderChannel:      6,
			RecipientChannel:   19,
			HandshakeConfirmed: true,
			StreamDataBuffer:   make(chan []byte, 1),
		},
	}

	return lme, mock
}

func TestCloseChannel_SendsCloseForAMTSenderChannel(t *testing.T) {
	lme, mock := newCloseChannelFixture()

	lme.CloseChannel()

	assert.Len(t, mock.sent, 1, "abandoning a confirmed channel must send exactly one CHANNEL_CLOSE")
	assert.Equal(t, apf.BuildChannelCloseBytes(6), mock.sent[0],
		"close must address AMT's sender channel so AMT frees the slot it allocated")
	assert.False(t, lme.Session.HandshakeConfirmed, "confirmed flag must clear so we never double-close")
}

func TestCloseChannel_IsIdempotent(t *testing.T) {
	lme, mock := newCloseChannelFixture()

	lme.CloseChannel()
	lme.CloseChannel()

	assert.Len(t, mock.sent, 1, "a second call must not send another close for the same channel")
}

func TestCloseChannel_SkipsWhenAMTAlreadyClosed(t *testing.T) {
	lme, mock := newCloseChannelFixture()
	// apf.ProcessChannelClose nils StreamDataBuffer when AMT's own CHANNEL_CLOSE
	// targets our confirmed channel; the slot is already free.
	lme.Session.StreamDataBuffer = nil

	lme.CloseChannel()

	assert.Empty(t, mock.sent, "must not close a channel AMT has already torn down")
}

func TestCloseChannel_SkipsWhenNoChannelConfirmed(t *testing.T) {
	lme, mock := newCloseChannelFixture()
	lme.Session.HandshakeConfirmed = false

	lme.CloseChannel()

	assert.Empty(t, mock.sent, "no confirmed channel means there is no slot to release")
}

func TestCloseChannel_NilSessionDoesNotPanic(t *testing.T) {
	lme := &LMEConnection{Command: pthi.Command{Heci: &capturingHECIMock{}}}

	assert.NotPanics(t, lme.CloseChannel)
}

func TestCloseChannel_SendErrorIsBestEffort(t *testing.T) {
	lme, mock := newCloseChannelFixture()
	mock.sendErr = errors.New("heci write failed")

	assert.NotPanics(t, lme.CloseChannel, "teardown must survive a failed close")
	assert.False(t, lme.Session.HandshakeConfirmed, "state must clear even when the close fails")
}
