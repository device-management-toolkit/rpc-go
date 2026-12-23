/*********************************************************************
 * Copyright (c) Intel Corporation 2022
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package lm

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/pthi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

type transportPeer struct {
	incoming  chan []byte
	outgoing  chan []byte
	stop      chan struct{}
	transport *lmeTransport
}

func newTransportPeer(t *testing.T) *transportPeer {
	t.Helper()

	peer := &transportPeer{incoming: make(chan []byte, 64), outgoing: make(chan []byte, 64), stop: make(chan struct{})}

	peer.transport = newLMETransport(func() ([]byte, int, error) {
		select {
		case frame := <-peer.incoming:
			return frame, len(frame), nil
		case <-peer.stop:
			return nil, 0, io.ErrClosedPipe
		}
	}, func(frame []byte) error {
		peer.outgoing <- append([]byte(nil), frame...)

		return nil
	}, 12, 16, map[uint32]bool{defaultLMEPort: true})
	go peer.transport.listen()

	t.Cleanup(func() {
		peer.transport.retire()
		close(peer.stop)

		select {
		case <-peer.transport.done:
		case <-time.After(time.Second):
			t.Error("APF reader leaked")
		}
	})

	return peer
}

func nextTransportFrame(t *testing.T, peer *transportPeer, kind byte) []byte {
	t.Helper()

	select {
	case frame := <-peer.outgoing:
		require.Equal(t, kind, frame[0])

		return frame
	case <-time.After(time.Second):
		t.Fatal("missing APF frame")

		return nil
	}
}

func openTransportChannel(t *testing.T, peer *transportPeer, window uint32, generation uint64) uint32 {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	opened := make(chan error, 1)
	go func() { opened <- peer.transport.open(ctx, defaultLMEPort, generation) }()

	frame := nextTransportFrame(t, peer, apf.APF_CHANNEL_OPEN)
	local, err := apf.ChannelOpenSender(frame)
	require.NoError(t, err)

	confirmation := []byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}
	confirmation = binary.BigEndian.AppendUint32(confirmation, local)
	confirmation = binary.BigEndian.AppendUint32(confirmation, 3)

	confirmation = binary.BigEndian.AppendUint32(confirmation, window)
	peer.incoming <- confirmation

	require.NoError(t, <-opened)

	return local
}

func TestPersistentTransportRotatesWithoutReaderRestart(t *testing.T) {
	peer := newTransportPeer(t)
	for index := uint32(1); index <= 40; index++ {
		local := openTransportChannel(t, peer, 16, uint64(index)*7)
		require.Equal(t, index, local)

		generation, stream := peer.transport.startStream()
		require.Equal(t, uint64(index)*7, generation)

		peer.incoming <- apf.BuildChannelCloseBytes(0)

		peer.incoming <- apf.BuildChannelDataBytes(local, []byte("final"))

		peer.incoming <- apf.BuildChannelCloseBytes(local)

		select {
		case event := <-stream:
			require.Equal(t, []byte("final"), event.Data)
			require.Equal(t, generation, event.Generation)
		case <-time.After(time.Second):
			t.Fatal("final data was not delivered")
		}

		event := <-stream
		require.ErrorIs(t, event.Err, io.EOF)
		// Delivery may return credit before AMT's close arrives, so an
		// adjust can legitimately precede the close reply.
		closeFrame := <-peer.outgoing
		if closeFrame[0] == apf.APF_CHANNEL_WINDOW_ADJUST {
			closeFrame = nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
		}

		require.Equal(t, byte(apf.APF_CHANNEL_CLOSE), closeFrame[0])
		require.Equal(t, uint32(3), binary.BigEndian.Uint32(closeFrame[1:]))
		peer.transport.retire()
	}
}

func TestPersistentTransportPendingCloseAndWindow(t *testing.T) {
	peer := newTransportPeer(t)
	local := openTransportChannel(t, peer, 3, 1)
	peer.transport.mu.Lock()
	channel := peer.transport.current.channel
	peer.transport.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	sent := make(chan error, 1)
	go func() { sent <- channel.Send(ctx, []byte("abcdef"), 12) }()

	frame := nextTransportFrame(t, peer, apf.APF_CHANNEL_DATA)
	require.Equal(t, []byte("abc"), frame[9:])

	select {
	case <-sent:
		t.Fatal("send exceeded peer credit")
	default:
	}

	peer.incoming <- apf.BuildChannelWindowAdjustBytes(local, 3)

	require.Equal(t, []byte("def"), nextTransportFrame(t, peer, apf.APF_CHANNEL_DATA)[9:])
	require.NoError(t, <-sent)
	peer.transport.retire()
	nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
	peer.transport.mu.Lock()
	require.Len(t, peer.transport.channels, 1)
	peer.transport.mu.Unlock()

	peer.incoming <- apf.BuildChannelCloseBytes(local)

	openTransportChannel(t, peer, 3, 1)
}

func TestPersistentTransportForwardAndFailure(t *testing.T) {
	peer := newTransportPeer(t)
	peer.transport.OnGlobalRequest(apf.GlobalRequest{RequestType: "cancel-tcpip-forward", Port: defaultLMEPort})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, peer.transport.open(ctx, defaultLMEPort, 1), context.Canceled)
	peer.transport.OnGlobalRequest(apf.GlobalRequest{RequestType: "tcpip-forward", Port: defaultLMEPort})
	openTransportChannel(t, peer, 16, 1)

	_, stream := peer.transport.startStream()
	peer.incoming <- []byte{apf.APF_DISCONNECT, 0, 0, 0, 11}

	event := <-stream
	require.ErrorContains(t, event.Err, "reason 11")
	require.False(t, errors.Is(event.Err, io.EOF))
}

func TestPersistentTransportOpenFailures(t *testing.T) {
	for _, reason := range []uint32{1, 2, 3, 4} {
		t.Run(strconv.FormatUint(uint64(reason), 10), func(t *testing.T) {
			peer := newTransportPeer(t)

			var retired uint32
			if reason == 4 {
				retired = openTransportChannel(t, peer, 16, 1)
				peer.transport.retire()
				nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()

			opened := make(chan error, 1)
			go func() { opened <- peer.transport.open(ctx, defaultLMEPort, 1) }()

			frame := nextTransportFrame(t, peer, apf.APF_CHANNEL_OPEN)
			local, err := apf.ChannelOpenSender(frame)
			require.NoError(t, err)

			failure := []byte{apf.APF_CHANNEL_OPEN_FAILURE}
			failure = binary.BigEndian.AppendUint32(failure, local)

			failure = binary.BigEndian.AppendUint32(failure, reason)
			peer.incoming <- failure

			if reason == 3 {
				var openErr *apf.ChannelOpenError
				require.ErrorAs(t, <-opened, &openErr)
				require.Equal(t, reason, openErr.Reason)

				return
			}

			if reason == 1 {
				peer.transport.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeForwardRequest, Port: defaultLMEPort})
			}

			if reason == 4 {
				peer.incoming <- apf.BuildChannelCloseBytes(retired)
			}

			frame = nextTransportFrame(t, peer, apf.APF_CHANNEL_OPEN)
			local, err = apf.ChannelOpenSender(frame)
			require.NoError(t, err)

			confirmation := []byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}
			confirmation = binary.BigEndian.AppendUint32(confirmation, local)
			confirmation = binary.BigEndian.AppendUint32(confirmation, 3)

			confirmation = binary.BigEndian.AppendUint32(confirmation, 16)
			peer.incoming <- confirmation

			require.NoError(t, <-opened)
		})
	}
}

func TestPersistentTransportSlotLimit(t *testing.T) {
	peer := newTransportPeer(t)
	for index := 0; index < lmeChannelLimit; index++ {
		openTransportChannel(t, peer, 16, 1)
		peer.transport.retire()
		nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	require.ErrorIs(t, peer.transport.open(ctx, defaultLMEPort, 1), context.DeadlineExceeded)
	peer.transport.mu.Lock()
	require.ErrorIs(t, peer.transport.err, context.DeadlineExceeded)
	peer.transport.mu.Unlock()

	select {
	case <-peer.outgoing:
		t.Fatal("opened a ninth pending channel")
	default:
	}
}

func TestPersistentTransportReclaimsFullPoolBeforeDeadline(t *testing.T) {
	peer := newTransportPeer(t)
	for index := 0; index < lmeChannelLimit; index++ {
		openTransportChannel(t, peer, 16, 1)
		peer.transport.retire()
		nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
	}

	peer.incoming <- apf.BuildChannelCloseBytes(1)

	require.Equal(t, uint32(9), openTransportChannel(t, peer, 16, 1))
}

func TestPersistentTransportCreditsOnlyAfterDelivery(t *testing.T) {
	peer := newTransportPeer(t)
	local := openTransportChannel(t, peer, 16, 1)

	_, stream := peer.transport.startStream()
	peer.incoming <- apf.BuildChannelDataBytes(local, []byte("12345678"))

	select {
	case <-peer.outgoing:
		t.Fatal("credited bytes before consumer accepted them")
	default:
	}

	event := <-stream
	require.Equal(t, local, event.Channel)
	require.Equal(t, []byte("12345678"), event.Data)
	adjust := nextTransportFrame(t, peer, apf.APF_CHANNEL_WINDOW_ADJUST)
	require.Equal(t, uint32(8), binary.BigEndian.Uint32(adjust[5:]))
	peer.transport.retire()
	nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)

	select {
	case _, ok := <-stream:
		if ok {
			_, ok = <-stream
		}

		require.False(t, ok)
	case <-time.After(time.Second):
		t.Fatal("retired delivery goroutine leaked")
	}
}

func TestPersistentTransportWindowConfiguration(t *testing.T) {
	for _, value := range []string{"", "invalid", "4095", "65537", "32768", "65536"} {
		t.Run("window="+value, func(t *testing.T) {
			t.Setenv("RPC_LME_RX_WINDOW", value)

			expected := uint32(apf.LME_RX_WINDOW_SIZE)
			if value == "32768" {
				expected = 32768
			}

			if value == "65536" {
				expected = 65536
			}

			require.Equal(t, expected, lmeRXWindow())
		})
	}
}

type persistentRead struct {
	frame []byte
	err   error
}

type persistentDevice struct {
	heci.Interface
	reads  chan persistentRead
	opened atomic.Int32
	closed atomic.Int32
}

func (d *persistentDevice) Init(bool, bool) error {
	d.opened.Add(1)

	return nil
}

func (d *persistentDevice) Close()                { d.closed.Add(1) }
func (d *persistentDevice) GetBufferSize() uint32 { return 128 }

func (d *persistentDevice) ReceiveMessage(buffer []byte, _ *uint32) (int, error) {
	select {
	case incoming := <-d.reads:
		return copy(buffer, incoming.frame), incoming.err
	case <-time.After(5 * time.Millisecond):
		return 0, heci.ErrReadTimeout
	}
}

func (d *persistentDevice) SendMessage(frame []byte, _ *uint32) (int, error) {
	switch frame[0] {
	case apf.APF_PROTOCOLVERSION:
		for _, port := range []uint32{defaultLMEPort, 623} {
			request := binary.BigEndian.AppendUint32([]byte{apf.APF_GLOBAL_REQUEST}, uint32(len(lmeForwardRequest)))
			request = append(request, lmeForwardRequest...)
			request = append(request, 1)
			request = binary.BigEndian.AppendUint32(request, 0)

			request = binary.BigEndian.AppendUint32(request, port)
			d.reads <- persistentRead{frame: request}
		}
	case apf.APF_CHANNEL_OPEN:
		local, err := apf.ChannelOpenSender(frame)
		if err != nil {
			return 0, err
		}

		confirmation := binary.BigEndian.AppendUint32([]byte{apf.APF_CHANNEL_OPEN_CONFIRMATION}, local)
		confirmation = binary.BigEndian.AppendUint32(confirmation, 3)

		confirmation = binary.BigEndian.AppendUint32(confirmation, 64)
		d.reads <- persistentRead{frame: confirmation}
	}

	return len(frame), nil
}

func TestPersistentTransportRecoveryAtHECIBoundary(t *testing.T) {
	device := &persistentDevice{reads: make(chan persistentRead, 16)}
	connection := &LMEConnection{Command: pthi.Command{Heci: device}, forwardPorts: map[uint32]bool{defaultLMEPort: true}}

	t.Cleanup(func() { require.NoError(t, connection.Close()) })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, connection.OpenTLSChannel(ctx))
	generation, stream := connection.StartTLSStream()
	require.Equal(t, uint64(1), generation)
	require.NoError(t, connection.Send([]byte("request")))

	device.reads <- persistentRead{err: heci.ErrDeviceReinitialized}

	event := <-stream
	require.ErrorIs(t, event.Err, heci.ErrDeviceReinitialized)
	connection.RetireTLSChannel()
	require.NoError(t, connection.OpenTLSChannel(ctx))
	generation, stream = connection.StartTLSStream()
	require.Equal(t, uint64(2), generation)
	require.Zero(t, device.opened.Load())
	require.Zero(t, device.closed.Load())

	device.reads <- persistentRead{frame: []byte{apf.APF_DISCONNECT, 0, 0, 0, 11}}

	require.ErrorContains(t, (<-stream).Err, "APF disconnected")
	connection.RetireTLSChannel()
	require.NoError(t, connection.OpenTLSChannel(ctx))
	generation, _ = connection.StartTLSStream()
	require.Equal(t, uint64(3), generation)
	require.Equal(t, int32(1), device.opened.Load())
	require.Equal(t, int32(1), device.closed.Load())
}

func TestPersistentTransportAMT16PortSwitchWithoutTLSAdvertisement(t *testing.T) {
	device := &persistentDevice{reads: make(chan persistentRead, 16)}
	connection := &LMEConnection{
		Command:      pthi.Command{Heci: device},
		forwardPorts: map[uint32]bool{defaultLMEPort: true, 623: true},
	}
	connection.SetPort(16993)
	t.Cleanup(func() { require.NoError(t, connection.Close()) })

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	require.NoError(t, connection.OpenTLSChannel(ctx))
	generation, stream := connection.StartTLSStream()
	require.NotZero(t, generation)
	require.NotNil(t, stream)
	require.Zero(t, device.opened.Load())
	require.Zero(t, device.closed.Load())
}

func TestPersistentTransportExplicitTLSForwardCancellationBlocksOpen(t *testing.T) {
	device := &persistentDevice{reads: make(chan persistentRead, 16)}
	connection := &LMEConnection{
		Command:      pthi.Command{Heci: device},
		forwardPorts: map[uint32]bool{defaultLMEPort: true, 16993: false},
	}
	connection.SetPort(16993)
	t.Cleanup(func() { require.NoError(t, connection.Close()) })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	require.ErrorIs(t, connection.OpenTLSChannel(ctx), context.DeadlineExceeded)
	transport := connection.persistentTransport()
	transport.mu.Lock()
	nextChannel, channelCount := transport.next, len(transport.channels)
	transport.mu.Unlock()
	require.Zero(t, nextChannel-lmeLegacyChannelSpace)
	require.Zero(t, channelCount)
	transport.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeForwardRequest, Port: 16993})

	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	require.NoError(t, connection.OpenTLSChannel(ctx))
}

func TestPersistentTransportWaitsForNewTargetForward(t *testing.T) {
	peer := newTransportPeer(t)
	connection := &LMEConnection{persistent: peer.transport}
	version := connection.ForwardVersion(defaultLMEPort)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, connection.WaitForForward(ctx, defaultLMEPort, version), context.Canceled)
	peer.transport.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeForwardRequest, Port: 16993})
	require.ErrorIs(t, connection.WaitForForward(ctx, defaultLMEPort, version), context.Canceled)
	peer.transport.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeForwardRequest, Port: defaultLMEPort})
	require.NoError(t, connection.WaitForForward(context.Background(), defaultLMEPort, version))
}

func TestAPFInitHandlerRecordsForwardCancellation(t *testing.T) {
	h := &apfInitHandler{}

	h.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeForwardRequest, Port: 16993})
	require.True(t, h.seenPorts[16993])

	h.OnGlobalRequest(apf.GlobalRequest{RequestType: lmeCancelForwardRequest, Port: 16993})
	require.False(t, h.seenPorts[16993])

	h.OnGlobalRequest(apf.GlobalRequest{RequestType: "other", Port: 623})
	require.NotContains(t, h.seenPorts, uint32(623))
}

func TestCloseUnblocksPendingOpen(t *testing.T) {
	device := &persistentDevice{reads: make(chan persistentRead, 16)}
	connection := &LMEConnection{
		Command:      pthi.Command{Heci: device},
		forwardPorts: map[uint32]bool{defaultLMEPort: true, 16993: false},
	}
	connection.SetPort(16993)

	opened := make(chan error, 1)
	// No deadline: the open waits for a withdrawn port until Close fails the transport.
	go func() { opened <- connection.OpenTLSChannel(context.Background()) }()

	require.Eventually(t, func() bool { return connection.persistentTransport() != nil }, time.Second, time.Millisecond)

	closed := make(chan error, 1)
	go func() { closed <- connection.Close() }()

	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked behind a pending open")
	}

	select {
	case err := <-opened:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("pending open was not released by Close")
	}
}
