/*********************************************************************
 * Copyright (c) Intel Corporation 2022
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/
package rps

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/device-management-toolkit/rpc-go/v2/internal/flags"
	"github.com/device-management-toolkit/rpc-go/v2/internal/lm"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/utils"
	log "github.com/sirupsen/logrus"
)

type Executor struct {
	server           AMTActivationServer
	localManagement  lm.LocalMananger
	isLME            bool
	payload          Payload
	data             chan []byte
	errors           chan error
	waitGroup        *sync.WaitGroup
	localTlsEnforced bool
	lmConnected      bool // tracks if LMS connection is active (for TLS tunnel persistence)
	lmListening      bool // a streaming TLS-tunnel reader is running for the current LMS connection
	peerClosed       bool // AMT closed the LMS connection after answering; reconnect on the next request
	stream           <-chan lm.StreamEvent
	streamGeneration uint64
	tlsSessionID     string
	abortErr         error // why this side ended the session early (e.g. the LMS connection failed)
}

func NewExecutor(flags flags.Flags) (Executor, error) {
	// these are closed in the close function for each lm implementation
	lmDataChannel := make(chan []byte)
	lmErrorChannel := make(chan error)

	port := utils.LMSPort
	if flags.LocalTlsEnforced {
		port = utils.LMSTLSPort
	}

	client := Executor{
		server:           NewAMTActivationServer(&flags),
		localManagement:  lm.NewLMSConnection(utils.LMSAddress, port, flags.LocalTlsEnforced, lmDataChannel, lmErrorChannel, flags.ControlMode, flags.SkipAmtCertCheck),
		data:             lmDataChannel,
		errors:           lmErrorChannel,
		waitGroup:        &sync.WaitGroup{},
		localTlsEnforced: flags.LocalTlsEnforced,
	}

	// TEST CONNECTION TO SEE IF LMS EXISTS
	log.Debugf("Attempting LMS connection on port %s (TLS: %t)", port, flags.LocalTlsEnforced)

	err := client.localManagement.Connect()
	if err != nil {
		if flags.LocalTlsEnforced {
			return client, utils.LMSConnectionFailed
		}
		// client.localManagement.Close()
		log.Debug("LMS not running, using LME Connection")

		client.localManagement = lm.NewLMEConnection(lmDataChannel, lmErrorChannel, client.waitGroup)
		client.isLME = true
		client.localManagement.Initialize()
	} else {
		log.Debug("Using existing LMS connection")
		client.localManagement.Close()
	}

	err = client.server.Connect(flags.SkipCertCheck)
	if err != nil {
		// TODO: should the connection be closed?
		// client.localManagement.Close()
		log.Error("error connecting to RPS")
	}

	return client, err
}

// MakeItSo drives the RPS session to completion. It returns the exit-code error for a failure RPS
// reported (see AMTActivationServer.LastError; this includes an `error` message from an RPS
// release that sends no failure block), the send error when the request never reached RPS, an
// error when the session ended before RPS reported a result (see sessionResult), or nil on success.
func (e *Executor) MakeItSo(messageRequest Message) error {
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)

	rpsDataChannel := e.server.Listen()

	log.Debug("sending activation request to RPS")

	err := e.server.Send(messageRequest)
	if err != nil {
		// The request never reached RPS, so nothing was provisioned: report it instead of exiting 0.
		// The caller logs the returned error.
		return err
	}

	defer func() { e.localManagement.Close() }()

	for {
		select {
		case dataFromServer, ok := <-rpsDataChannel:
			if !ok {
				log.Error("RPS connection closed while waiting for server messages")
				close(e.data)
				close(e.errors)

				if err := e.server.Close(); err != nil {
					log.Error("RPS connection close failed", err)
				}

				return e.sessionResult()
			}

			shallIReturn := e.HandleDataFromRPS(dataFromServer)
			if shallIReturn { // quits the loop -- we're either done or reached a point where we need to stop
				close(e.data)
				close(e.errors)

				return e.sessionResult()
			}
		case dataFromLM, ok := <-e.data:
			// TLS-tunnel mode: AMT's bytes arrive here from the streaming reader at any time,
			// not only right after a request, so the main loop forwards them to RPS. The
			// non-TLS and LME paths never reach this case: HandleDataFromRPS consumes their
			// single reply itself before returning.
			if ok {
				e.HandleDataFromLM(dataFromLM)
			}
		case errFromLMS, ok := <-e.errors:
			// Same for read errors from the streaming reader.
			if ok && errFromLMS != nil {
				e.handleStreamedEvent(lm.StreamEvent{Generation: e.streamGeneration, Err: errFromLMS})
			}
		case event := <-e.stream:
			e.handleStreamedEvent(event)
		case <-interrupt:
			e.HandleInterrupt()

			return e.sessionResult()
		}
	}
}

func (e *Executor) HandleInterrupt() {
	log.Info("interrupt")

	// Cleanly close the connection by sending a close message and then
	// waiting (with timeout) for the server to close the connection.
	// err := e.localManagement.Close()
	// if err != nil {
	// 	log.Error("Connection close failed", err)
	// 	return
	// }
	close(e.data)
	close(e.errors)

	err := e.server.Close()
	if err != nil {
		log.Error("Connection close failed", err)

		return
	}
}

// sessionResult is the error MakeItSo returns when the session ends. A failure RPS reported wins.
// Without one, the run only succeeded if RPS sent its final success message; otherwise the
// session stopped early and the exit code must say so: the LMS connection failed on this side
// (abortErr), or RPS went away, the run was interrupted or a frame could not be read, in which
// case the command being run names the flow that did not finish.
func (e *Executor) sessionResult() error {
	if e.server.LastError != nil {
		return e.server.LastError
	}

	if e.server.Completed {
		return nil
	}

	if e.abortErr != nil {
		return e.abortErr
	}

	code := e.server.exitCodeForUnstructuredError()
	code.Details = "session ended before RPS reported a result"

	return code
}

func (e *Executor) HandleDataFromRPS(dataFromServer []byte) bool {
	msgPayload := e.server.ProcessMessage(dataFromServer)
	if msgPayload == nil {
		return true
	} else if string(msgPayload) == "heartbeat" {
		return false
	}

	// Progress sentinel: keep the loop alive, forward nothing to LMS.
	if string(msgPayload) == ProgressSentinel {
		return false
	}

	// Detect port_switch sentinel from ProcessMessage
	if bytes.HasPrefix(msgPayload, []byte(PortSwitchSentinel)) {
		jsonData := string(msgPayload[len(PortSwitchSentinel):])

		err := e.handlePortSwitch(jsonData)
		if err != nil {
			log.Error("Port switch failed: ", err)

			e.abortErr = utils.AMTConnectionFailed

			return true
		}

		return false
	}

	// Detect TLS ClientHello - need to close old connection for new handshake
	isTLSClientHello := len(msgPayload) >= 6 && msgPayload[0] == 0x16 && msgPayload[5] == 0x01

	var request Message

	_ = json.Unmarshal(dataFromServer, &request)

	newTLSSession := request.Method == MethodTLSData && request.TLSSessionID != "" && request.TLSSessionID != e.tlsSessionID
	if (isTLSClientHello || newTLSSession) && e.lmConnected {
		e.localManagement.Close()
		e.lmConnected = false
		e.lmListening = false
		e.stream = nil
	}

	// The session ID advertises streaming support. Choose the reader when a tunnel
	// starts. A later chunk without an ID preserves it, including after closure,
	// so connection_reset still identifies the failed tunnel. An ID-less ClientHello
	// starts a legacy buffered tunnel.
	if request.Method == MethodTLSData && (isTLSClientHello || newTLSSession || (!e.lmConnected && request.TLSSessionID != "")) {
		e.tlsSessionID = request.TLSSessionID
	}

	// AMT closed the connection after its last answer (HTTP "Connection: close"). A new TLS
	// session (ClientHello) simply reconnects; any other record belongs to the dead session,
	// so tell RPS now instead of writing it to a fresh socket and waiting for a timeout.
	if e.localTlsEnforced && e.peerClosed && !isTLSClientHello && !newTLSSession {
		log.Warn("LMS connection was closed by AMT after its last response - sending connection_reset")

		resetMsg := e.payload.CreateMessageResponse([]byte("connection_closed"), MethodConnectionReset)

		resetMsg.TLSSessionID = e.tlsSessionID
		if err := e.server.Send(resetMsg); err != nil {
			log.Error(err)
		}

		return false
	}

	if !e.localTlsEnforced || !e.lmConnected {
		err := e.localManagement.Connect()
		if err != nil {
			log.Error(err)

			e.abortErr = utils.AMTConnectionFailed

			return true
		}

		e.lmConnected = true
		e.peerClosed = false

		if e.isLME {
			go e.localManagement.Listen()

			e.waitGroup.Wait()
		}
	}

	if e.localTlsEnforced && e.tlsSessionID != "" {
		// TLS tunnel: one streaming reader per LMS connection forwards AMT's bytes to RPS as
		// they arrive (lm.LMSConnection.StartTLSStream); they are delivered through MakeItSo's
		// select, so this handler returns as soon as the request is written.
		if !e.lmListening {
			reader, ok := e.localManagement.(lm.TLSStreamReader)
			if !ok {
				log.Error("local management does not support TLS streaming")

				e.abortErr = utils.AMTConnectionFailed

				return true
			}

			e.streamGeneration, e.stream = reader.StartTLSStream()
			e.lmListening = true
		}

		if err := e.localManagement.Send(msgPayload); err != nil {
			log.Error(err)
			e.handleStreamedEvent(lm.StreamEvent{Generation: e.streamGeneration, Err: err})

			return false
		}

		return false
	}

	if !e.isLME {
		go e.localManagement.Listen()
	}

	err := e.localManagement.Send(msgPayload)
	if err != nil {
		log.Error(err)

		e.abortErr = utils.AMTConnectionFailed

		return true
	}

	for {
		select {
		case dataFromLM := <-e.data:
			if len(dataFromLM) == 0 {
				e.closeLocalManagement()

				if e.localTlsEnforced {
					log.Warn("Empty response from LMS - sending connection_reset")

					resetMsg := e.payload.CreateMessageResponse([]byte("connection_closed"), MethodConnectionReset)
					e.server.Send(resetMsg)
				}

				return false
			}

			e.HandleDataFromLM(dataFromLM)

			if e.isLME {
				e.waitGroup.Wait()
			}

			if !e.localTlsEnforced {
				e.closeLocalManagement()
			}

			return false
		case errFromLMS := <-e.errors:
			if errFromLMS != nil {
				if e.localTlsEnforced && errors.Is(errFromLMS, lm.ErrLMSReadTimeoutNoData) {
					// TLS 1.3 has normal rounds where LMS emits no immediate bytes
					// (e.g. encrypted handshake transition records). Treat as
					// non-fatal so the LMS socket and AMT-side TLS state stay alive
					// and the next queued tls_data message rides the same connection.
					log.Trace("No LMS data before read timeout for this TLS round-trip; continuing without connection_reset")

					return false
				}

				log.Error("LMS error: ", errFromLMS)

				if e.localTlsEnforced {
					e.localManagement.Close()
					e.lmConnected = false
					resetMsg := e.payload.CreateMessageResponse([]byte("lms_error"), MethodConnectionReset)
					e.server.Send(resetMsg)

					return false
				}

				e.abortErr = utils.AMTConnectionFailed

				return true
			}
		}
	}
}

// closeLocalManagement ends the per-message connection. LMS gets a new TCP connection per
// message; LME keeps /dev/mei0 open for the whole session (closed in MakeItSo), since
// Close() releases the MEI handle and the next Connect() would fail on it.
func (e *Executor) closeLocalManagement() {
	if !e.isLME {
		e.localManagement.Close()
	}

	e.lmConnected = false
}

func (e *Executor) handlePortSwitch(jsonData string) error {
	var psPayload PortSwitchPayload
	if err := json.Unmarshal([]byte(jsonData), &psPayload); err != nil {
		return err
	}

	log.Infof("Port switch: closing LMS connection, waiting %ds for AMT TLS restart", psPayload.Delay)

	// Close existing LMS connection (its streaming reader, if any, exits silently)
	e.localManagement.Close()
	e.lmConnected = false
	e.lmListening = false
	e.stream = nil

	// Wait for AMT to restart its TLS subsystem
	time.Sleep(time.Duration(psPayload.Delay) * time.Second)

	// Create new LMS connection channels
	lmDataChannel := make(chan []byte)
	lmErrorChannel := make(chan error)

	// Create new plain TCP LMS connection on the TLS port.
	// rpc-go only passes raw bytes — the actual TLS handshake is handled
	// by RPS's TLSTunnelManager through the WebSocket tunnel.
	newLM := lm.NewLMSConnection(
		utils.LMSAddress,
		psPayload.Port,
		true, // useTls flag (for read timeouts and tls_data method)
		lmDataChannel,
		lmErrorChannel,
		0,     // controlMode not needed for port switch
		false, // skipCertCheck not relevant — no TLS at this layer
	)

	maxRetries := 5

	var connectErr error

	for i := 0; i < maxRetries; i++ {
		connectErr = newLM.Connect()
		if connectErr == nil {
			break
		}

		log.Warnf("Port switch: LMS connect attempt %d/%d failed: %v", i+1, maxRetries, connectErr)
		time.Sleep(5 * time.Second)
	}

	if connectErr != nil {
		return connectErr
	}

	// Replace the LMS connection
	e.localManagement = newLM
	e.isLME = false
	e.data = lmDataChannel
	e.errors = lmErrorChannel
	e.lmConnected = true
	e.localTlsEnforced = true
	e.localManagement.Close() // Close test connection, will reconnect on next message
	e.lmConnected = false
	e.lmListening = false // the next tls_data message reconnects and starts a new streaming reader

	log.Info("Port switch: successfully switched to port ", psPayload.Port)

	// Send port_switch_ack back to RPS
	ackMsg := e.payload.CreateMessageResponse([]byte("ok"), MethodPortSwitchAck)
	if err := e.server.Send(ackMsg); err != nil {
		return err
	}

	log.Info("Port switch: sent port_switch_ack to RPS")

	return nil
}

func (e *Executor) HandleDataFromLM(data []byte) {
	if len(data) > 0 {
		method := "response"
		if e.localTlsEnforced {
			method = MethodTLSData
		}

		err := e.server.Send(e.payload.CreateMessageResponse(data, method))
		if err != nil {
			log.Error(err)
		}
	}
}

// Discard obsolete readers before forwarding bytes or changing the current tunnel.
func (e *Executor) handleStreamedEvent(event lm.StreamEvent) {
	if event.Generation != e.streamGeneration {
		log.Debug("discarding obsolete LMS stream event")

		return
	}

	if len(event.Data) > 0 {
		message := e.payload.CreateMessageResponse(event.Data, MethodTLSData)

		message.TLSSessionID = e.tlsSessionID
		if err := e.server.Send(message); err != nil {
			log.Error(err)
		}
	}

	if event.Err == nil {
		return
	}

	e.localManagement.Close()
	e.lmConnected = false
	e.lmListening = false

	e.stream = nil
	if e.localTlsEnforced {
		// RPC cannot determine whether encrypted bytes contained a complete response.
		// RPS drains TLS input and decides whether EOF interrupted a pending operation.
		resetMsg := e.payload.CreateMessageResponse([]byte(event.Err.Error()), MethodConnectionReset)
		resetMsg.TLSSessionID = e.tlsSessionID
		resetMsg.StreamClosed = errors.Is(event.Err, io.EOF)

		e.peerClosed = true
		if err := e.server.Send(resetMsg); err != nil {
			log.Error(err)
		}
	}
}
