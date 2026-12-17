package lm

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
)

const (
	maxLMERXWindow        = 65536
	lmeLegacyChannelSpace = 32
)

type LMETLSConnection interface {
	TLSStreamReader
	OpenTLSChannel(context.Context) error
	RetireTLSChannel()
}

func lmeRXWindow() uint32 {
	window, err := strconv.ParseUint(os.Getenv("RPC_LME_RX_WINDOW"), 10, 32)
	if err != nil || window < apf.LME_RX_WINDOW_SIZE || window > maxLMERXWindow {
		return apf.LME_RX_WINDOW_SIZE
	}

	return uint32(window)
}

func (lme *LMEConnection) persistentTransport() *lmeTransport {
	lme.persistentMu.Lock()
	defer lme.persistentMu.Unlock()

	return lme.persistent
}

func (lme *LMEConnection) OpenTLSChannel(ctx context.Context) error {
	lme.persistentMu.Lock()
	defer lme.persistentMu.Unlock()

	transport := lme.persistent
	if transport != nil {
		transport.mu.Lock()
		failure := transport.err
		transport.mu.Unlock()

		if failure != nil {
			transport.shutdown()

			select {
			case <-transport.done:
			case <-ctx.Done():
				return ctx.Err()
			}

			if err := lme.recoverPersistent(failure); err != nil {
				return err
			}

			transport = nil
		}
	}

	if transport == nil {
		transport = newLMETransport(lme.receivePersistent, lme.sendAPF, lme.Command.Heci.GetBufferSize(), lmeRXWindow(), lme.forwardPorts)
		transport.next = lmeLegacyChannelSpace

		lme.persistent = transport
		go transport.listen()
	}

	port := lme.port
	if port == 0 {
		port = defaultLMEPort
	}

	if err := transport.open(ctx, port, lme.streamGeneration+1); err != nil {
		return err
	}

	lme.streamGeneration++

	return nil
}

func (lme *LMEConnection) recoverPersistent(failure error) error {
	if errors.Is(failure, heci.ErrDeviceReinitialized) {
		return lme.ReestablishAPF()
	}

	return lme.Initialize()
}

func (lme *LMEConnection) ForwardVersion(port uint32) uint64 {
	transport := lme.persistentTransport()
	if transport == nil {
		return 0
	}

	transport.mu.Lock()
	defer transport.mu.Unlock()

	return transport.forwardEpoch[port]
}

func (lme *LMEConnection) WaitForForward(ctx context.Context, port uint32, version uint64) error {
	transport := lme.persistentTransport()
	if transport == nil {
		return io.ErrClosedPipe
	}

	entry := &lmeChannel{forwardEpoch: version}

	return transport.waitRetry(ctx, entry, port, 1, 0)
}

func (lme *LMEConnection) receivePersistent() ([]byte, int, error) {
	frame, count, err := lme.Command.Receive()
	lme.observeHECIError(err)

	if err == nil && count > 0 && count <= len(frame) {
		lme.observeAPF("receive", frame[:count])
	}

	return frame, count, err
}

func (lme *LMEConnection) RetireTLSChannel() {
	if transport := lme.persistentTransport(); transport != nil {
		transport.retire()
	}
}

func (lme *LMEConnection) StartTLSStream() (uint64, <-chan StreamEvent) {
	if transport := lme.persistentTransport(); transport != nil {
		return transport.startStream()
	}

	return 0, nil
}

func (t *lmeTransport) sendData(data []byte) error {
	t.mu.Lock()
	entry := t.current
	t.mu.Unlock()

	if entry == nil {
		return io.ErrClosedPipe
	}

	ctx, cancel := context.WithTimeout(context.Background(), utils.TLSTunnelResponseTimeout*time.Second)
	defer cancel()

	return entry.channel.Send(ctx, data, t.maxMessage)
}

func (t *lmeTransport) shutdown() {
	t.retire()
	t.failure(io.ErrClosedPipe)
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, entry := range t.channels {
		if entry.cancel != nil {
			entry.cancel()
		}
	}
}
