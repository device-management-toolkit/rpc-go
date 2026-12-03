/*********************************************************************
 * Copyright (c) Intel Corporation 2024
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt

import (
	"context"
	cryptotls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/cim/elementsettingdata"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/client"
	"github.com/device-management-toolkit/go-wsman-messages/v2/pkg/wsman/ips/ipv6portsettings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newUntrustedTLSServer starts a TLS server whose self-signed certificate a
// default tls.Config rejects, like AMT's certificate after activation.
func newUntrustedTLSServer(t *testing.T) string {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	return server.Listener.Addr().String()
}

func dialUntrustedTLS(ctx context.Context, addr string) (net.Conn, error) {
	dialer := &cryptotls.Dialer{Config: &cryptotls.Config{}}

	return dialer.DialContext(ctx, "tcp", addr)
}

func TestIsCertVerificationError(t *testing.T) {
	_, certErr := dialUntrustedTLS(context.Background(), newUntrustedTLSServer(t))
	require.Error(t, certErr, "a self-signed certificate must fail default verification")

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "untrusted certificate", err: certErr, want: true},
		{name: "wrapped untrusted certificate", err: fmt.Errorf("%w: %w", ErrAMTCertNotVerified, certErr), want: true},
		{name: "connection refused", err: syscall.ECONNREFUSED, want: false},
		{name: "EOF", err: io.EOF, want: false},
		{name: "timeout", err: timeoutErr{}, want: false},
		{name: "nil", err: nil, want: false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isCertVerificationError(tt.err))
		})
	}
}

func TestProbeLMS_UntrustedCertificateFailsFast(t *testing.T) {
	addr := newUntrustedTLSServer(t)
	attempts := 0

	conn, err := probeLMS(func(ctx context.Context) (net.Conn, error) {
		attempts++

		return dialUntrustedTLS(ctx, addr)
	}, time.Second, 5*time.Second, time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Equal(t, 1, attempts, "a rejected certificate is not an LMS restart and must not be retried")
	assert.True(t, isCertVerificationError(err), "the certificate error must reach SetupWsmanClient intact")
	assert.False(t, errors.Is(err, errLMSUpButUnready))
}

// timeoutErr implements net.Error with Timeout() == true.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestIsDialTimeout(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"context deadline", context.DeadlineExceeded, true},
		{"net timeout", timeoutErr{}, true},
		{"connection refused", syscall.ECONNREFUSED, false},
		{"generic error", errors.New("boom"), false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isDialTimeout(tt.err))
		})
	}
}

// opTimeoutErr wraps a net.Error timeout in a *net.OpError carrying the dial
// target address, mirroring what net.Dialer.DialContext returns on a real
// connect timeout. addr is the "host:port" the dial targeted.
func opTimeoutErr(addr string) error {
	host, port, _ := net.SplitHostPort(addr)

	return &net.OpError{
		Op:   "dial",
		Net:  "tcp4",
		Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: atoiOrZero(port)},
		Err:  timeoutErr{},
	}
}

func atoiOrZero(s string) int {
	n := 0

	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}

		n = n*10 + int(r-'0')
	}

	return n
}

// TestLMSUpButUnready_TimeoutClassification pins the loopback gating: a dial
// timeout only means "LMS up, keep off HECI" when the dial targeted loopback.
// A timeout against a routable address (localhost mis-resolving to a corporate
// IP) must NOT be read as LMS-up, so the caller can fall back to HECI.
func TestLMSUpButUnready_TimeoutClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"loopback timeout is lms-up", opTimeoutErr("127.0.0.1:16992"), true},
		{"routable timeout is not lms-up", opTimeoutErr("10.49.14.88:16992"), false},
		{"bare timeout (no addr) defaults lms-up", context.DeadlineExceeded, true},
		{"eof is lms-up regardless of addr", io.EOF, true},
		{"reset is lms-up", syscall.ECONNRESET, true},
		{"refused is not lms-up", syscall.ECONNREFUSED, false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, lmsUpButUnready(tt.err))
		})
	}
}

// TestProbeLMS_RoutableTimeoutFallsBackToHECI reproduces the AMT16 local-mode
// failure: "localhost" resolved to a rotating routable IP, so every dial timed
// out against a host LMS never listens on. probeLMS must return the raw error
// (not errLMSUpButUnready) so the caller falls back to HECI instead of
// hard-failing after the recovery budget.
func TestProbeLMS_RoutableTimeoutFallsBackToHECI(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++

		return nil, opTimeoutErr("10.49.14.88:16992")
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.NotErrorIs(t, err, errLMSUpButUnready, "a routable-IP timeout must not claim LMS-up; caller needs HECI fallback")
	assert.Equal(t, 1, attempts, "a non-loopback timeout is not a restart; do not burn the recovery budget retrying")
}

func TestProbeLMS_SuccessNoRetry(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++

		return &net.TCPConn{}, nil
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.NoError(t, err)
	assert.NotNil(t, conn)
	assert.Equal(t, 1, attempts, "success must not retry")
}

func TestProbeLMS_RefusedFailsFast(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++

		return nil, syscall.ECONNREFUSED
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Equal(t, 1, attempts, "a refused dial (LMS down) must not be retried")
}

func TestProbeLMS_TimeoutRetriesThenGivesUp(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++

		return nil, context.DeadlineExceeded
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.ErrorIs(t, err, errLMSUpButUnready, "an exhausted timeout must signal LMS-up so the caller skips HECI")
	assert.Greater(t, attempts, 1, "a timeout must be retried, not fail on the first attempt")
}

// TestProbeLMS_EOFTreatedAsLMSUp reproduces the AMT21 LMS log: the LMS TLS dial
// is accepted then dropped with EOF while the AMT/LMS port stack restarts. That
// means LMS is up and owns the MEI, so probeLMS must retry and ultimately signal
// errLMSUpButUnready rather than returning a raw error that triggers HECI fallback.
func TestProbeLMS_EOFTreatedAsLMSUp(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++

		return nil, io.EOF
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.ErrorIs(t, err, errLMSUpButUnready, "an EOF dial means LMS is up; caller must not fall back to HECI")
	assert.ErrorIs(t, err, io.EOF, "the underlying dial error should remain wrapped")
	assert.Greater(t, attempts, 1, "an EOF dial must be retried while LMS restarts")
}

// TestProbeLMS_EOFThenSuccess verifies that once LMS finishes restarting, a
// subsequent successful dial is returned and no LMS-up error is surfaced.
func TestProbeLMS_EOFThenSuccess(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++
		if attempts < 2 {
			return nil, io.EOF
		}

		return &net.TCPConn{}, nil
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.NoError(t, err)
	assert.NotNil(t, conn)
	assert.Equal(t, 2, attempts, "should stop retrying once LMS answers")
}

func TestProbeLMS_TimeoutThenSuccess(t *testing.T) {
	attempts := 0

	conn, err := probeLMS(func(context.Context) (net.Conn, error) {
		attempts++
		if attempts < 2 {
			return nil, timeoutErr{}
		}

		return &net.TCPConn{}, nil
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.NoError(t, err)
	assert.NotNil(t, conn)
	assert.Equal(t, 2, attempts, "should stop retrying once LMS answers")
}

// trackedConn records whether it was closed. It embeds net.TCPConn only to
// satisfy net.Conn; none of the embedded methods are called.
type trackedConn struct {
	net.TCPConn

	closed bool
}

func (c *trackedConn) Close() error {
	c.closed = true

	return nil
}

// TestProbeLMS_ClosesConnReturnedWithError covers a dialer that hands back a
// usable-looking conn alongside an error (a connect that completed but whose
// handshake failed). Nothing reads that conn, so probeLMS must close it or the
// retry loop leaks a descriptor per attempt for the whole recovery budget.
func TestProbeLMS_ClosesConnReturnedWithError(t *testing.T) {
	var conns []*trackedConn

	_, err := probeLMS(func(context.Context) (net.Conn, error) {
		c := &trackedConn{}
		conns = append(conns, c)

		return c, io.EOF
	}, time.Millisecond, 5*time.Millisecond, time.Millisecond)

	require.Error(t, err)
	require.NotEmpty(t, conns, "dial should have been attempted")

	for i, c := range conns {
		assert.True(t, c.closed, "conn from attempt %d returned with an error was not closed", i+1)
	}
}

// TestProbeLMS_DoesNotOverrunBudget pins the per-attempt timeout clamp: with a
// dial timeout far larger than the remaining budget, an unclamped attempt would
// block for the full dial timeout past the deadline.
func TestProbeLMS_DoesNotOverrunBudget(t *testing.T) {
	const (
		dialTimeout = 500 * time.Millisecond
		budget      = 50 * time.Millisecond
		retryDelay  = time.Millisecond
	)

	start := time.Now()

	// Block until the context the probe supplies expires, so the attempt lasts
	// exactly as long as probeLMS allows it to.
	_, err := probeLMS(func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()

		return nil, ctx.Err()
	}, dialTimeout, budget, retryDelay)

	elapsed := time.Since(start)

	// Clamped, the single attempt ends with the budget (~50ms). Unclamped it runs
	// the full dial timeout (~500ms). The bound sits well between the two so slow
	// CI machines do not flake it.
	const slack = 200 * time.Millisecond

	require.Error(t, err)
	assert.Less(t, elapsed, budget+slack,
		"probe overran its budget by a full dial timeout; per-attempt timeout is not clamped to the remaining budget")
}

const (
	esdEnvelopeOpen  = `<?xml version="1.0" encoding="UTF-8"?><a:Envelope xmlns:a="http://www.w3.org/2003/05/soap-envelope" xmlns:b="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:c="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:g="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:h="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ElementSettingData"><a:Header></a:Header><a:Body>`
	esdEnvelopeClose = `</a:Body></a:Envelope>`
	cimSchema        = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/"
	amtSchema        = "http://intel.com/wbem/wscim/1/amt-schema/1/"
	ipsSchema        = "http://intel.com/wbem/wscim/1/ips-schema/1/"
)

// esdItem renders one CIM_ElementSettingData pull item.
func esdItem(meURI, meDeviceID, sdURI, sdInstanceID string, isCurrent int) string {
	return fmt.Sprintf(`<h:CIM_ElementSettingData><h:IsCurrent>%d</h:IsCurrent><h:IsDefault>1</h:IsDefault><h:IsNext>1</h:IsNext>`+
		`<h:ManagedElement><b:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</b:Address><b:ReferenceParameters><c:ResourceURI>%s</c:ResourceURI><c:SelectorSet><c:Selector Name="CreationClassName">x</c:Selector><c:Selector Name="DeviceID">%s</c:Selector></c:SelectorSet></b:ReferenceParameters></h:ManagedElement>`+
		`<h:SettingData><b:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</b:Address><b:ReferenceParameters><c:ResourceURI>%s</c:ResourceURI><c:SelectorSet><c:Selector Name="InstanceID">%s</c:Selector></c:SelectorSet></b:ReferenceParameters></h:SettingData>`+
		`</h:CIM_ElementSettingData>`, isCurrent, meURI, meDeviceID, sdURI, sdInstanceID)
}

func esdPullPage(context string, endOfSequence bool, items ...string) string {
	end := ""
	if endOfSequence {
		end = "<g:EndOfSequence></g:EndOfSequence>"
	}

	return esdEnvelopeOpen + "<g:PullResponse><g:EnumerationContext>" + context + "</g:EnumerationContext><g:Items>" +
		strings.Join(items, "") + "</g:Items>" + end + "</g:PullResponse>" + esdEnvelopeClose
}

func esdEnumerateResponse(context string) string {
	return esdEnvelopeOpen + "<g:EnumerateResponse><g:EnumerationContext>" + context + "</g:EnumerationContext></g:EnumerateResponse>" + esdEnvelopeClose
}

var (
	wifiIPv6Item = esdItem(cimSchema+"CIM_WiFiPort", "Intel(r) AMT Wireless Port 0",
		ipsSchema+"IPS_IPv6PortSettings", "Intel(r) IPS IPv6 Settings 1", 1)
	wiredEthernetSettingsItem = esdItem(cimSchema+"CIM_EthernetPort", "Intel(r) AMT Ethernet Port 0",
		amtSchema+"AMT_EthernetPortSettings", "Intel(r) AMT Ethernet Port Settings 0", 1)
	otherEthernetIPv6Item = esdItem(cimSchema+"CIM_EthernetPort", "Intel(r) AMT Ethernet Port 1",
		ipsSchema+"IPS_IPv6PortSettings", "Intel(r) IPS IPv6 Settings 1", 1)
	wiredIPv6Item = esdItem(cimSchema+"CIM_EthernetPort", "Intel(r) AMT Ethernet Port 0",
		ipsSchema+"IPS_IPv6PortSettings", "Intel(r) IPS IPv6 Settings 0", 2)
)

// scriptedTransport answers WS-Management requests from a queue of canned
// responses per action and records every request body it received.
type scriptedTransport struct {
	responses map[string][]string
	requests  []string
	actions   []string
}

var wsmanActions = map[string]string{
	"http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate": "Enumerate",
	"http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull":      "Pull",
	"http://schemas.xmlsoap.org/ws/2004/09/transfer/Get":          "Get",
	"http://schemas.xmlsoap.org/ws/2004/09/transfer/Put":          "Put",
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	body := string(b)
	s.requests = append(s.requests, body)

	action := ""

	for uri, name := range wsmanActions {
		if strings.Contains(body, ">"+uri+"<") {
			action = name
		}
	}

	s.actions = append(s.actions, action)

	queue := s.responses[action]
	if len(queue) == 0 {
		return nil, fmt.Errorf("no scripted response for action %q", action)
	}

	resp := queue[0]
	if len(queue) > 1 {
		s.responses[action] = queue[1:]
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/soap+xml"}},
		Body:       io.NopCloser(strings.NewReader(resp)),
		Request:    req,
	}, nil
}

func (s *scriptedTransport) count(action string) int {
	n := 0

	for _, a := range s.actions {
		if a == action {
			n++
		}
	}

	return n
}

func newScriptedWSMAN(responses map[string][]string) (*GoWSMANMessages, *scriptedTransport) {
	transport := &scriptedTransport{responses: responses}
	g := &GoWSMANMessages{wsmanMessages: wsman.NewMessages(client.Parameters{Target: "localhost", Transport: transport})}

	return g, transport
}

func TestGetWiredIPv6Association_MatchesWiredItemAcrossPages(t *testing.T) {
	g, transport := newScriptedWSMAN(map[string][]string{
		"Enumerate": {esdEnumerateResponse("ctx-1")},
		"Pull": {
			esdPullPage("ctx-2", false, wifiIPv6Item, wiredEthernetSettingsItem),
			esdPullPage("ctx-3", true, otherEthernetIPv6Item, wiredIPv6Item),
		},
	})

	item, err := g.GetWiredIPv6Association()
	require.NoError(t, err)

	assert.Equal(t, 2, transport.count("Pull"), "must keep pulling until EndOfSequence")
	assert.Contains(t, transport.requests[1], "ctx-1")
	assert.Contains(t, transport.requests[2], "ctx-2", "second Pull must use the context from the first page")

	assert.True(t, strings.HasSuffix(item.ManagedElement.ReferenceParameters.ResourceURI, "CIM_EthernetPort"))
	assert.True(t, strings.HasSuffix(item.SettingData.ReferenceParameters.ResourceURI, "IPS_IPv6PortSettings"))
	require.NotEmpty(t, item.SettingData.ReferenceParameters.SelectorSet.Selectors)
	assert.Equal(t, "Intel(r) IPS IPv6 Settings 0", item.SettingData.ReferenceParameters.SelectorSet.Selectors[0].Text)
	assert.Equal(t, elementsettingdata.IsCurrentNotCurrent, item.IsCurrent)
}

func TestGetWiredIPv6Association_NoMatchIsNotSupported(t *testing.T) {
	tests := []struct {
		name  string
		pages []string
	}{
		{name: "empty pull", pages: []string{esdPullPage("ctx-2", true)}},
		{name: "only non-matching items", pages: []string{
			esdPullPage("ctx-2", false, wifiIPv6Item),
			esdPullPage("ctx-2", true, wiredEthernetSettingsItem, otherEthernetIPv6Item),
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, _ := newScriptedWSMAN(map[string][]string{
				"Enumerate": {esdEnumerateResponse("ctx-1")},
				"Pull":      tt.pages,
			})

			_, err := g.GetWiredIPv6Association()
			require.ErrorIs(t, err, ErrIPv6NotSupported)
		})
	}
}

func TestGetWiredIPv6Association_PageCapExceeded(t *testing.T) {
	// The last scripted response repeats, so Pull never reports EndOfSequence.
	g, transport := newScriptedWSMAN(map[string][]string{
		"Enumerate": {esdEnumerateResponse("ctx-a")},
		"Pull":      {esdPullPage("ctx-2", false, wifiIPv6Item)},
	})

	_, err := g.GetWiredIPv6Association()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrIPv6NotSupported)
	assert.Equal(t, maxElementSettingDataPages, transport.count("Pull"))
}

func TestGetWiredIPv6Association_EnumerateError(t *testing.T) {
	g, _ := newScriptedWSMAN(map[string][]string{})

	_, err := g.GetWiredIPv6Association()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrIPv6NotSupported)
}

func TestSetWiredIPv6Association_PutsIsCurrent(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		want    string
	}{
		{name: "enable", enabled: true, want: "<h:IsCurrent>1</h:IsCurrent>"},
		{name: "disable", enabled: false, want: "<h:IsCurrent>2</h:IsCurrent>"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, transport := newScriptedWSMAN(map[string][]string{
				"Enumerate": {esdEnumerateResponse("ctx-1")},
				"Pull":      {esdPullPage("ctx-2", true, wiredIPv6Item)},
				"Put":       {esdEnvelopeOpen + esdEnvelopeClose},
			})

			item, err := g.GetWiredIPv6Association()
			require.NoError(t, err)

			require.NoError(t, g.SetWiredIPv6Association(item, tt.enabled))
			require.Equal(t, 1, transport.count("Put"))

			put := transport.requests[len(transport.requests)-1]
			assert.Contains(t, put, tt.want)
			assert.Contains(t, put, "Intel(r) AMT Ethernet Port 0")
			assert.Contains(t, put, "Intel(r) IPS IPv6 Settings 0")
		})
	}
}

func TestGetWiredIPv6Settings_GetsWiredInstance(t *testing.T) {
	getResponse := `<?xml version="1.0" encoding="UTF-8"?><a:Envelope xmlns:a="http://www.w3.org/2003/05/soap-envelope" xmlns:h="http://intel.com/wbem/wscim/1/ips-schema/1/IPS_IPv6PortSettings"><a:Header></a:Header><a:Body>` +
		`<h:IPS_IPv6PortSettings><h:CurrentAddressInfo>fe80::1,0,1</h:CurrentAddressInfo><h:CurrentAddressInfo>2001:db8::5,1,1</h:CurrentAddressInfo><h:InstanceID>Intel(r) IPS IPv6 Settings 0</h:InstanceID><h:InterfaceIDType>0</h:InterfaceIDType></h:IPS_IPv6PortSettings>` +
		`</a:Body></a:Envelope>`

	g, transport := newScriptedWSMAN(map[string][]string{"Get": {getResponse}})

	settings, err := g.GetWiredIPv6Settings()
	require.NoError(t, err)

	require.Len(t, transport.requests, 1)
	assert.Contains(t, transport.requests[0], ipv6portsettings.WiredInstanceID)
	assert.Equal(t, ipv6portsettings.WiredInstanceID, settings.InstanceID)
	assert.Equal(t, []string{"fe80::1,0,1", "2001:db8::5,1,1"}, settings.CurrentAddressInfo)
}
