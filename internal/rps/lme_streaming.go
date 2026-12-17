package rps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/device-management-toolkit/rpc-go/v2/internal/lm"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
)

func (e *Executor) canSelectLMETLS(request ProcessedMessage) bool {
	if !e.tlsTunnelActive || request.Method != MethodTLSData {
		return false
	}

	if _, ok := e.localManagement.(lm.LMETLSConnection); !ok {
		return false
	}

	return e.lmePersistent || (os.Getenv("RPC_LME_STREAMING") != "0" && request.TLSSessionID != "")
}

func (e *Executor) selectLMETLSSession(request ProcessedMessage) bool {
	if _, retired := e.retiredTLSSessions[request.TLSSessionID]; retired && request.TLSSessionID != "" {
		return true
	}

	hello := len(request.Payload) >= 6 && request.Payload[0] == 0x16 && request.Payload[5] == 0x01

	newSession := request.TLSSessionID != "" && request.TLSSessionID != e.tlsSessionID
	if hello || newSession {
		e.retireLMEStream()
		e.setTLSSession(request.TLSSessionID)
	}

	if e.peerClosed && !hello && !newSession {
		e.sendLMEReset(io.EOF, false)

		return true
	}

	return false
}

func (e *Executor) retireLMEStream() {
	e.stopLMEWatchdog()
	e.stopLMEForwarder()
	e.stream = nil
	e.streamGeneration = 0
	e.lmeStreamChannel = 0
	e.lmConnected = false

	e.lmListening = false
	if connection, ok := e.localManagement.(lm.LMETLSConnection); ok {
		connection.RetireTLSChannel()
	}
}

func (e *Executor) prepareLMEPersistent() error {
	if e.lmConnected {
		return nil
	}

	connection, ok := e.localManagement.(lm.LMETLSConnection)
	if !ok {
		return errors.New("LME transport does not support persistent TLS channels")
	}

	if !e.lmePersistent {
		if err := e.finishLegacyLMEReader(); err != nil {
			return err
		}

		e.lmePersistent = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()

	if err := connection.OpenTLSChannel(ctx); err != nil {
		return fmt.Errorf("open LME TLS channel: %w", err)
	}

	generation, stream := connection.StartTLSStream()
	if stream == nil || generation == 0 {
		return errors.New("LME transport returned no confirmed stream")
	}

	e.streamGeneration = generation
	e.lmeStreamChannel = 0
	e.lmConnected = true
	e.lmListening = true

	e.peerClosed = false
	if e.tlsSessionID != "" {
		e.stream = stream
		e.touchLMEWatchdog()
	} else {
		e.startLMEBufferedStream(stream)
	}

	return nil
}

func (e *Executor) finishLegacyLMEReader() error {
	connection, ok := e.localManagement.(*lm.LMEConnection)
	if !ok || e.lmeListenDone == nil {
		return nil
	}

	e.stopLMEForwarder()
	connection.StopListen()

	select {
	case <-e.lmeListenDone:
		e.lmeListenDone = nil

		connection.CloseChannel()

		return nil
	case <-time.After(lmeListenStopTimeout):
		return errors.New("previous LME reader did not stop")
	}
}

func (e *Executor) startLMEBufferedStream(stream <-chan lm.StreamEvent) {
	stop, done := make(chan struct{}), make(chan struct{})
	e.lmeForwarderStop, e.lmeForwarderDone = stop, done

	e.lmeListenDone = done
	go func() {
		defer close(done)

		for {
			select {
			case <-stop:
				return
			case event, ok := <-stream:
				if !ok {
					return
				}

				if event.Err != nil {
					select {
					case e.data <- nil:
					case <-stop:
					}

					return
				}

				if len(event.Data) != 0 {
					select {
					case e.data <- event.Data:
					case <-stop:
						return
					}
				}
			}
		}
	}()
}

func (e *Executor) handleLMEStreamedEvent(event lm.StreamEvent) {
	if event.Generation != e.streamGeneration {
		return
	}

	if event.Channel != 0 && e.lmeStreamChannel != 0 && event.Channel != e.lmeStreamChannel {
		return
	}

	if event.Channel != 0 {
		e.lmeStreamChannel = event.Channel
	}

	if len(event.Data) != 0 {
		message := e.payload.CreateMessageResponse(event.Data, MethodTLSData)

		message.TLSSessionID = e.tlsSessionID
		if err := e.server.Send(message); err != nil {
			event.Err = err
		} else {
			e.touchLMEWatchdog()

			if connection, ok := e.localManagement.(*lm.LMEConnection); ok {
				connection.ObserveForward()
			}
		}
	}

	if event.Err == nil {
		return
	}

	e.retireLMEStream()
	e.peerClosed = true
	e.sendLMEReset(event.Err, errors.Is(event.Err, io.EOF))
}

func (e *Executor) sendLMEReset(err error, streamClosed bool) {
	message := e.payload.CreateMessageResponse([]byte(err.Error()), MethodConnectionReset)
	message.TLSSessionID = e.tlsSessionID

	message.StreamClosed = streamClosed
	if err := e.server.Send(message); err != nil {
		log.Error(err)
	}
}

func (e *Executor) touchLMEWatchdog() {
	if e.lmeWatchdog == nil {
		e.lmeWatchdog = time.NewTimer(utils.TLSTunnelResponseTimeout * time.Second)
	} else {
		e.lmeWatchdog.Reset(utils.TLSTunnelResponseTimeout * time.Second)
	}
}

func (e *Executor) stopLMEWatchdog() {
	if e.lmeWatchdog != nil {
		e.lmeWatchdog.Stop()
		e.lmeWatchdog = nil
	}
}

func (e *Executor) lmeWatchdogChannel() <-chan time.Time {
	if e.isLME && e.lmeWatchdog != nil {
		return e.lmeWatchdog.C
	}

	return nil
}

type lmeForwardWaiter interface {
	ForwardVersion(uint32) uint64
	WaitForForward(context.Context, uint32, uint64) error
}

func (e *Executor) waitLMEPortSwitch(portText string, delay time.Duration) error {
	waiter, ok := e.localManagement.(lmeForwardWaiter)
	if !ok || !e.lmePersistent || os.Getenv("RPC_LME_EVENT_WAIT") != "1" {
		return waitWithSignal(delay)
	}

	port, err := strconv.ParseUint(portText, 10, 32)
	if err != nil {
		return fmt.Errorf("port switch: invalid port %q: %w", portText, err)
	}

	started := time.Now()

	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(interrupt, delay)
	defer cancel()

	err = waiter.WaitForForward(ctx, uint32(port), waiter.ForwardVersion(uint32(port)))

	if interrupt.Err() != nil {
		return fmt.Errorf("port-switch wait interrupted: %w", interrupt.Err())
	}

	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}

	return waitWithSignal(max(0, delay-time.Since(started)))
}
