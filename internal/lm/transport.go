package lm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
)

const (
	lmeForwardRequest = "tcpip-forward"
	lmeChannelLimit   = 8
	lmeChannelWordEnd = 5
	lmeOpenAttempts   = 3
	lmeOpenBackoff    = 100 * time.Millisecond
)

type lmeChannel struct {
	forwardEpoch uint64
	closeEpoch   uint64
	channel      *apf.Channel
	number       uint32
	generation   uint64
	retired      bool
	cancel       context.CancelFunc
	stream       <-chan StreamEvent
}

type lmeTransport struct {
	apf.DefaultHandler
	mu           sync.Mutex
	writeMu      sync.Mutex
	channels     map[uint32]*lmeChannel
	ports        map[uint32]bool
	forwardEpoch map[uint32]uint64
	closeEpoch   uint64
	changed      chan struct{}
	done         chan struct{}
	ctx          context.Context
	cancel       context.CancelFunc
	err          error
	next         uint32
	current      *lmeChannel
	window       uint32
	maxMessage   uint32
	write        func([]byte) error
	read         func() ([]byte, int, error)
}

func newLMETransport(read func() ([]byte, int, error), write func([]byte) error, maxMessage, window uint32, ports map[uint32]bool) *lmeTransport {
	if window == 0 {
		window = apf.LME_RX_WINDOW_SIZE
	}

	ctx, cancel := context.WithCancel(context.Background())

	t := &lmeTransport{
		channels: make(map[uint32]*lmeChannel), ports: make(map[uint32]bool),
		forwardEpoch: make(map[uint32]uint64),
		changed:      make(chan struct{}), done: make(chan struct{}), ctx: ctx, cancel: cancel,
		window: window, maxMessage: maxMessage, read: read, write: write,
	}
	for port, ready := range ports {
		t.ports[port] = ready
	}

	return t
}

func (t *lmeTransport) notifyLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

func (t *lmeTransport) failure(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.err != nil {
		return
	}

	t.err = err
	for _, entry := range t.channels {
		entry.channel.Fail(err)
	}

	t.cancel()
	t.notifyLocked()
}

func (t *lmeTransport) send(frame []byte) error {
	t.writeMu.Lock()
	t.mu.Lock()
	failed := t.err
	t.mu.Unlock()

	if failed != nil {
		t.writeMu.Unlock()

		return failed
	}

	err := t.write(frame)
	t.writeMu.Unlock()

	if err != nil {
		t.failure(err)
	}

	return err
}

func (t *lmeTransport) OnGlobalRequest(req apf.GlobalRequest) bool {
	if req.RequestType != lmeForwardRequest && req.RequestType != "cancel-tcpip-forward" {
		return false
	}

	t.mu.Lock()
	t.ports[req.Port] = req.RequestType == lmeForwardRequest
	t.forwardEpoch[req.Port]++
	t.notifyLocked()
	t.mu.Unlock()

	return false
}

func (t *lmeTransport) OnDisconnect(reason uint32) {
	t.failure(fmt.Errorf("APF disconnected: reason %d", reason))
}

func (t *lmeTransport) listen() {
	defer close(t.done)

	processor := apf.NewProcessorWithOptions(t, apf.ProcessorOptions{RejectIncomingChannels: true})
	for t.ctx.Err() == nil {
		frame, count, err := t.read()
		if heci.IsReadTimeout(err) {
			continue
		}

		if err != nil {
			t.failure(err)

			return
		}

		if count == 0 {
			continue
		}

		if count < 0 || count > len(frame) {
			t.failure(io.ErrUnexpectedEOF)

			return
		}

		frame = frame[:count]
		if err := t.process(frame, processor); err != nil {
			t.failure(err)

			return
		}
	}
}

func (t *lmeTransport) process(frame []byte, processor *apf.Processor) error {
	if frame[0] < apf.APF_CHANNEL_OPEN_CONFIRMATION || frame[0] > apf.APF_CHANNEL_CLOSE {
		reply := processor.Process(frame, nil)
		if reply.Len() != 0 {
			return t.send(reply.Bytes())
		}

		return nil
	}

	if len(frame) < lmeChannelWordEnd {
		return io.ErrUnexpectedEOF
	}

	number := binary.BigEndian.Uint32(frame[1:lmeChannelWordEnd])

	t.mu.Lock()
	entry := t.channels[number]
	t.mu.Unlock()

	if entry == nil {
		return nil
	}

	reply, err := entry.channel.Handle(frame)
	if err != nil {
		return err
	}

	if len(reply) != 0 {
		if err := t.send(reply); err != nil {
			return err
		}
	}

	t.mu.Lock()

	retired := entry.retired
	if entry.channel.IsClosed() {
		delete(t.channels, number)

		if frame[0] == apf.APF_CHANNEL_CLOSE {
			t.closeEpoch++
		}

		t.notifyLocked()
	}
	t.mu.Unlock()

	if retired {
		return entry.channel.Close()
	}

	return nil
}

func (t *lmeTransport) reserve(ctx context.Context, port uint32) (*lmeChannel, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		t.mu.Lock()
		if t.err != nil {
			err := t.err
			t.mu.Unlock()

			return nil, err
		}

		ready, known := t.ports[port]
		if (!known || ready) && len(t.channels) < lmeChannelLimit {
			if t.next == ^uint32(0) {
				t.mu.Unlock()

				return nil, errors.New("LME channel number space exhausted")
			}

			t.next++
			entry := &lmeChannel{number: t.next}
			entry.forwardEpoch = t.forwardEpoch[port]
			entry.closeEpoch = t.closeEpoch
			entry.channel = apf.NewChannel(entry.number, t.window, t.send)
			t.channels[entry.number] = entry
			t.mu.Unlock()

			return entry, nil
		}

		changed := t.changed
		t.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (t *lmeTransport) open(ctx context.Context, port uint32, generation uint64) error {
	for attempt := 0; attempt < lmeOpenAttempts; attempt++ {
		entry, err := t.reserve(ctx, port)
		if err != nil {
			t.mu.Lock()
			full := len(t.channels) >= lmeChannelLimit
			t.mu.Unlock()

			if full && errors.Is(err, context.DeadlineExceeded) {
				t.failure(err)
			}

			return err
		}

		frame := apf.ChannelOpenPortWithWindow(int(entry.number), port, t.window)
		if err := t.send(frame.Bytes()); err != nil {
			return err
		}

		err = entry.channel.WaitOpen(ctx)
		if err == nil {
			t.mu.Lock()
			entry.generation = generation
			t.current = entry
			t.mu.Unlock()

			return nil
		}

		var openErr *apf.ChannelOpenError
		if !errors.As(err, &openErr) {
			if ctx.Err() != nil {
				t.failure(err)
			}

			return err
		}

		if attempt+1 == lmeOpenAttempts || openErr.Reason == 3 {
			return err
		}

		if err := t.waitRetry(ctx, entry, port, openErr.Reason, attempt); err != nil {
			return err
		}
	}

	return errors.New("LME channel open retry limit reached")
}

func (t *lmeTransport) waitRetry(ctx context.Context, entry *lmeChannel, port, reason uint32, attempt int) error {
	if reason == 2 {
		timer := time.NewTimer(lmeOpenBackoff << attempt)
		defer timer.Stop()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}

	if reason != 1 && reason != 4 {
		return &apf.ChannelOpenError{Reason: reason}
	}

	for {
		t.mu.Lock()
		ready := reason == 1 && t.ports[port] && t.forwardEpoch[port] != entry.forwardEpoch
		reclaimed := reason == 4 && t.closeEpoch != entry.closeEpoch
		err, changed := t.err, t.changed
		t.mu.Unlock()

		if err != nil {
			return err
		}

		if ready || reclaimed {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (t *lmeTransport) retire() {
	t.mu.Lock()
	entry := t.current
	t.current = nil

	if entry != nil {
		entry.retired = true
		if entry.cancel != nil {
			entry.cancel()
		}
	}
	t.mu.Unlock()

	if entry != nil {
		if err := entry.channel.Close(); err != nil {
			t.failure(err)
		}
	}
}

func (t *lmeTransport) startStream() (uint64, <-chan StreamEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()

	entry := t.current
	if entry == nil {
		return 0, nil
	}

	if entry.stream == nil {
		ctx, cancel := context.WithCancel(context.Background())
		stream := make(chan StreamEvent)

		entry.stream, entry.cancel = stream, cancel
		go t.deliver(ctx, entry, stream)
	}

	return entry.generation, entry.stream
}

func (t *lmeTransport) deliver(ctx context.Context, entry *lmeChannel, stream chan StreamEvent) {
	defer close(stream)

	for {
		err := entry.channel.Deliver(ctx, func(data []byte) error {
			select {
			case stream <- StreamEvent{Generation: entry.generation, Channel: entry.number, Data: data}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if err != nil {
			select {
			case stream <- StreamEvent{Generation: entry.generation, Channel: entry.number, Err: err}:
			case <-ctx.Done():
			}

			return
		}
	}
}
