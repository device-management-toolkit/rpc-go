package lm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/apf"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/heci"
	log "github.com/sirupsen/logrus"
)

const (
	lmePerfField      = "lme_perf"
	apfWordSize       = 4
	apfChannelOffset  = 1
	apfValueOffset    = apfChannelOffset + apfWordSize
	apfWindowOffset   = apfValueOffset + apfWordSize
	apfOpenConfirmLen = apfWindowOffset + apfWordSize
)

func apfTraceFields(direction string, frame []byte) log.Fields {
	fields := log.Fields{"direction": direction, "frame_bytes": len(frame)}
	if len(frame) == 0 {
		return fields
	}

	fields["message_type"] = frame[0]
	if frame[0] == apf.APF_GLOBAL_REQUEST || frame[0] == apf.APF_CHANNEL_OPEN {
		traceAPFRequest(fields, frame)
	}

	if frame[0] == apf.APF_DISCONNECT && len(frame) >= apfValueOffset {
		fields["reason_code"] = binary.BigEndian.Uint32(frame[apfChannelOffset:apfValueOffset])
	}

	switch frame[0] {
	case apf.APF_CHANNEL_DATA, apf.APF_CHANNEL_CLOSE, apf.APF_CHANNEL_WINDOW_ADJUST,
		apf.APF_CHANNEL_OPEN_CONFIRMATION, apf.APF_CHANNEL_OPEN_FAILURE:
		if len(frame) >= apfValueOffset {
			fields["recipient_channel"] = binary.BigEndian.Uint32(frame[apfChannelOffset:apfValueOffset])
		}
	}

	if len(frame) < apfWindowOffset {
		return fields
	}

	value := binary.BigEndian.Uint32(frame[apfValueOffset:apfWindowOffset])

	switch frame[0] {
	case apf.APF_CHANNEL_DATA:
		fields["payload_bytes"] = value
	case apf.APF_CHANNEL_WINDOW_ADJUST:
		fields["window_increment"] = value
	case apf.APF_CHANNEL_OPEN_FAILURE:
		fields["reason_code"] = value
	case apf.APF_CHANNEL_OPEN_CONFIRMATION:
		fields["sender_channel"] = value
		if len(frame) >= apfOpenConfirmLen {
			fields["initial_window"] = binary.BigEndian.Uint32(frame[apfWindowOffset:apfOpenConfirmLen])
		}
	}

	return fields
}

func readAPFString(reader *bytes.Reader) (string, bool) {
	var length uint32
	if binary.Read(reader, binary.BigEndian, &length) != nil || uint64(length) > uint64(reader.Len()) {
		return "", false
	}

	value := make([]byte, int(length))
	if length == 0 {
		return "", true
	}

	if _, err := reader.Read(value); err != nil {
		return "", false
	}

	return string(value), true
}

func traceAPFRequest(fields log.Fields, frame []byte) {
	reader := bytes.NewReader(frame[1:])

	request, ok := readAPFString(reader)
	if !ok {
		return
	}

	if frame[0] == apf.APF_GLOBAL_REQUEST {
		if request != apf.APF_GLOBAL_REQUEST_STR_TCP_FORWARD_REQUEST && request != apf.APF_GLOBAL_REQUEST_STR_TCP_FORWARD_CANCEL_REQUEST {
			return
		}

		fields["request"] = request

		if _, err := reader.ReadByte(); err != nil {
			return
		}
	} else {
		var channel, window, reserved uint32
		for _, value := range []*uint32{&channel, &window, &reserved} {
			if binary.Read(reader, binary.BigEndian, value) != nil {
				return
			}
		}

		fields["sender_channel"] = channel
		fields["initial_window"] = window
	}

	if _, ok := readAPFString(reader); !ok {
		return
	}

	var port uint32
	if binary.Read(reader, binary.BigEndian, &port) == nil {
		fields["port"] = port
	}
}

type lmeDiagnostics struct {
	mu            sync.Mutex
	trace         bool
	counts        map[string]uint64
	waits         map[string]time.Duration
	opened        map[uint32]time.Time
	txWindow      uint64
	rxCredit      uint64
	round         uint64
	started       time.Time
	written       time.Time
	firstByte     time.Time
	lastByte      time.Time
	forwarded     time.Time
	requestBytes  int
	responseBytes uint64
}

func (d *lmeDiagnostics) countLocked(name string) {
	if d.counts == nil {
		d.counts = make(map[string]uint64)
	}

	d.counts[name]++
}

func (lme *LMEConnection) observeAPF(direction string, frame []byte) {
	fields := apfTraceFields(direction, frame)
	diagnostics := &lme.diagnostics
	diagnostics.mu.Lock()
	defer diagnostics.mu.Unlock()

	now := time.Now()

	diagnostics.countLocked(direction + "_frames")
	lme.observeAPFState(direction, fields, now)

	openResult := fields[lmePerfField] == "channel_open_result"
	if !log.IsLevelEnabled(log.DebugLevel) || (!diagnostics.trace && !openResult) {
		return
	}

	fields["lme_apf"] = true
	fields["timestamp"] = now.UTC().Format(time.RFC3339Nano)
	fields["round"] = diagnostics.round
	fields["write_attempt"] = direction == "send"

	if openResult {
		log.WithFields(fields).Debug("LME channel open result")
	}

	if diagnostics.trace {
		fields["tx_window_observed"] = diagnostics.txWindow
		fields["rx_credit_observed"] = diagnostics.rxCredit
		log.WithFields(fields).Debug("LME APF metadata")
	}
}

func (lme *LMEConnection) observeAPFState(direction string, fields log.Fields, now time.Time) {
	diagnostics := &lme.diagnostics
	messageType, _ := fields["message_type"].(byte)
	channel, _ := fields["sender_channel"].(uint32)
	recipient, _ := fields["recipient_channel"].(uint32)
	window, _ := fields["initial_window"].(uint32)
	payload, _ := fields["payload_bytes"].(uint32)
	increment, _ := fields["window_increment"].(uint32)

	if direction == "send" {
		switch messageType {
		case apf.APF_CHANNEL_OPEN:
			if diagnostics.opened == nil {
				diagnostics.opened = make(map[uint32]time.Time)
			}

			diagnostics.opened[channel] = now
			diagnostics.txWindow = 0
			diagnostics.rxCredit = uint64(window)
			diagnostics.countLocked("channel_opens")
		case apf.APF_CHANNEL_CLOSE:
			diagnostics.countLocked("channel_closes_sent")
		case apf.APF_CHANNEL_WINDOW_ADJUST:
			diagnostics.rxCredit += uint64(increment)
		case apf.APF_CHANNEL_DATA:
			fields["beyond_tx_window"] = uint64(payload) > diagnostics.txWindow
			if uint64(payload) > diagnostics.txWindow {
				diagnostics.countLocked("beyond_tx_window")
			}

			diagnostics.txWindow -= min(diagnostics.txWindow, uint64(payload))
		}

		return
	}

	switch messageType {
	case apf.APF_CHANNEL_OPEN_CONFIRMATION, apf.APF_CHANNEL_OPEN_FAILURE:
		if opened, ok := diagnostics.opened[recipient]; ok {
			fields["open_ms"] = float64(now.Sub(opened)) / float64(time.Millisecond)
			delete(diagnostics.opened, recipient)
		}

		if messageType == apf.APF_CHANNEL_OPEN_CONFIRMATION {
			diagnostics.txWindow = uint64(window)
			diagnostics.countLocked("channel_confirmations")
		} else {
			diagnostics.countLocked("open_failures")
		}

		fields[lmePerfField] = "channel_open_result"
	case apf.APF_CHANNEL_WINDOW_ADJUST:
		diagnostics.txWindow += uint64(increment)
	case apf.APF_CHANNEL_CLOSE:
		diagnostics.countLocked("channel_closes_received")
	case apf.APF_DISCONNECT:
		diagnostics.countLocked("disconnects")
	case apf.APF_CHANNEL_DATA:
		if diagnostics.firstByte.IsZero() {
			diagnostics.firstByte = now
		}

		diagnostics.lastByte = now
		diagnostics.responseBytes += uint64(payload)
		diagnostics.rxCredit -= min(diagnostics.rxCredit, uint64(payload))
	}
}

func (lme *LMEConnection) sendAPF(frame []byte) error {
	lme.observeAPF("send", frame)

	err := lme.Command.Send(frame)
	lme.observeHECIError(err)
	lme.diagnostics.mu.Lock()
	if err != nil {
		lme.diagnostics.countLocked("write_failures")
	} else if len(frame) > 0 && frame[0] == apf.APF_CHANNEL_DATA {
		lme.diagnostics.written = time.Now()
	}

	lme.diagnostics.mu.Unlock()

	return err
}

func (lme *LMEConnection) observeHECIError(err error) {
	if !errors.Is(err, heci.ErrDeviceReinitialized) {
		return
	}

	lme.diagnostics.mu.Lock()
	lme.diagnostics.countLocked("device_reinitializations")
	lme.diagnostics.mu.Unlock()
}

func (lme *LMEConnection) BeginRound(requestBytes int, clientHello bool) {
	diagnostics := &lme.diagnostics
	diagnostics.mu.Lock()
	defer diagnostics.mu.Unlock()

	diagnostics.round++
	diagnostics.started = time.Now()
	diagnostics.written = time.Time{}
	diagnostics.firstByte = time.Time{}
	diagnostics.lastByte = time.Time{}
	diagnostics.forwarded = time.Time{}
	diagnostics.requestBytes = requestBytes
	diagnostics.responseBytes = 0
	diagnostics.countLocked("rounds")

	if clientHello {
		diagnostics.countLocked("client_hellos")
	}
}

func (lme *LMEConnection) ObserveForward() {
	lme.diagnostics.mu.Lock()
	lme.diagnostics.forwarded = time.Now()
	lme.diagnostics.mu.Unlock()
}

func (lme *LMEConnection) FinishRound(reason string) {
	diagnostics := &lme.diagnostics
	diagnostics.mu.Lock()
	defer diagnostics.mu.Unlock()

	fields := log.Fields{
		lmePerfField: "round", "round": diagnostics.round, "exit_reason": reason,
		"request_bytes": diagnostics.requestBytes, "response_bytes": diagnostics.responseBytes,
		"duration_ms": float64(time.Since(diagnostics.started)) / float64(time.Millisecond),
	}
	if diagnostics.waits == nil {
		diagnostics.waits = make(map[string]time.Duration)
	}

	diagnostics.waits["round_"+reason] += time.Since(diagnostics.started)

	for name, timestamp := range map[string]time.Time{
		"heci_write": diagnostics.written, "first_byte": diagnostics.firstByte,
		"last_chunk": diagnostics.lastByte, "forwarded": diagnostics.forwarded,
	} {
		if !timestamp.IsZero() {
			fields[name+"_ms"] = float64(timestamp.Sub(diagnostics.started)) / float64(time.Millisecond)
		}
	}

	diagnostics.countLocked("exit_" + reason)
	log.WithFields(fields).Debug("LME round timing")
}

func (lme *LMEConnection) ObserveWait(name string, started time.Time) {
	duration := time.Since(started)

	lme.diagnostics.mu.Lock()
	if lme.diagnostics.waits == nil {
		lme.diagnostics.waits = make(map[string]time.Duration)
	}

	lme.diagnostics.waits[name] += duration
	lme.diagnostics.countLocked(name)
	lme.diagnostics.mu.Unlock()
	log.WithFields(log.Fields{lmePerfField: name, "duration_ms": float64(duration) / float64(time.Millisecond)}).Debug("LME lifecycle timing")
}

func (lme *LMEConnection) logSummary() {
	lme.diagnostics.mu.Lock()
	defer lme.diagnostics.mu.Unlock()

	waits := make(map[string]float64, len(lme.diagnostics.waits))
	for name, duration := range lme.diagnostics.waits {
		waits[name] = float64(duration) / float64(time.Millisecond)
	}

	counts := make(map[string]uint64, len(lme.diagnostics.counts))
	for name, count := range lme.diagnostics.counts {
		counts[name] = count
	}

	log.WithFields(log.Fields{lmePerfField: "summary", "counts": counts, "wait_ms": waits}).Debug("LME run summary")
}

func (lme *LMEConnection) enableAPFTrace() {
	lme.diagnostics.trace = os.Getenv("RPC_LME_APF_TRACE") == "1"
}
