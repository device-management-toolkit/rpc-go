package lm

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/pthi"
	"github.com/stretchr/testify/require"
)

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
		closeFrame := nextTransportFrame(t, peer, apf.APF_CHANNEL_CLOSE)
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
