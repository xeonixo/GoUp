package monitor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func listenUDP4(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func serveUDPPacket(conn *net.UDPConn, handler func([]byte) []byte) <-chan struct{} {
	received := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		close(received)
		response := handler(append([]byte(nil), buf[:n]...))
		if response != nil {
			_, _ = conn.WriteToUDP(response, addr)
		}
	}()
	return received
}

func checkUDPListener(listener *net.UDPConn, mode TLSMode, timeout time.Duration, tunnelProbe string) Result {
	return UDPChecker{}.Check(context.Background(), Monitor{
		ID:           1,
		Kind:         KindUDP,
		Target:       listener.LocalAddr().String(),
		TLSMode:      mode,
		Timeout:      timeout,
		ExpectedText: tunnelProbe,
	})
}

func TestBuildDNSProbeQueryAsksRootNS(t *testing.T) {
	query, id, err := buildDNSProbeQuery()
	if err != nil {
		t.Fatal(err)
	}
	if len(query) != 17 {
		t.Fatalf("query length = %d, want 17", len(query))
	}
	if got := binary.BigEndian.Uint16(query[0:2]); got != id {
		t.Fatalf("id = %d, want %d", got, id)
	}
	want := []byte{0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	if !bytes.Equal(query[2:], want) {
		t.Fatalf("query = % x, want % x", query[2:], want)
	}
	var message dns.Msg
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	if len(message.Question) != 1 || message.Question[0] != newDNSProbeQuestion() {
		t.Fatalf("question = %+v, want %+v", message.Question, newDNSProbeQuestion())
	}
}

func TestCheckUDPDNSAcceptsRefusedAsReachabilityPolicy(t *testing.T) {
	server := listenUDP4(t)
	serveUDPPacket(server, func(query []byte) []byte {
		response := append([]byte(nil), query...)
		response[2] |= 0x80
		response[3] = 0x05
		return response
	})

	result := checkUDPListener(server, "dns", 2*time.Second, "")
	if result.Status != StatusUp {
		t.Fatalf("status = %s (%s), want up for a matching REFUSED response", result.Status, result.Message)
	}
}

func TestCheckUDPDNSRejectsMismatchedAndMalformedResponses(t *testing.T) {
	tests := []struct {
		name        string
		response    func([]byte) []byte
		wantMessage string
	}{
		{
			name: "transaction ID mismatch",
			response: func(query []byte) []byte {
				response := append([]byte(nil), query...)
				response[0] ^= 0xff
				response[2] |= 0x80
				return response
			},
			wantMessage: "id mismatch",
		},
		{
			name: "QR missing",
			response: func(query []byte) []byte {
				return append([]byte(nil), query...)
			},
			wantMessage: "QR",
		},
		{
			name: "question type mismatch",
			response: func(query []byte) []byte {
				response := append([]byte(nil), query...)
				response[2] |= 0x80
				response[13] = 0
				response[14] = 1
				return response
			},
			wantMessage: "question mismatch",
		},
		{
			name: "opcode mismatch",
			response: func(query []byte) []byte {
				response := append([]byte(nil), query...)
				response[2] |= 0x90
				return response
			},
			wantMessage: "opcode mismatch",
		},
		{
			name: "malformed packet",
			response: func(query []byte) []byte {
				response := append([]byte(nil), query[:11]...)
				response[2] |= 0x80
				return response
			},
			wantMessage: "malformed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP4(t)
			serveUDPPacket(server, tc.response)
			result := checkUDPListener(server, "dns", time.Second, "")
			if result.Status != StatusDown || !strings.Contains(result.Message, tc.wantMessage) {
				t.Fatalf("result = %s (%s), want down containing %q", result.Status, result.Message, tc.wantMessage)
			}
		})
	}
}

func TestUDPModeComposeParseRoundTrips(t *testing.T) {
	kinds := []UDPProbeKind{UDPProbeKindDNS, UDPProbeKindNTP, UDPProbeKindWireGuard}
	families := []TCPAddressFamily{TCPAddressFamilyIPv4, TCPAddressFamilyIPv6, TCPAddressFamilyDual}
	for _, kind := range kinds {
		for _, family := range families {
			t.Run(string(kind)+"_"+string(family), func(t *testing.T) {
				mode := ComposeUDPMode(kind, family)
				if !IsValidUDPMode(mode) {
					t.Fatalf("composed mode %q is invalid", mode)
				}
				gotKind, gotFamily, err := ParseUDPModeStrict(mode)
				if err != nil {
					t.Fatal(err)
				}
				if gotKind != kind || gotFamily != family {
					t.Fatalf("round trip = %q/%q, want %q/%q", gotKind, gotFamily, kind, family)
				}
			})
		}
	}
}

func TestUDPModeRejectsUnknownRawValues(t *testing.T) {
	for _, mode := range []TLSMode{"garbage", "unknown", "dns_garbage", "wireguardx", "DNS", " dns"} {
		t.Run(string(mode), func(t *testing.T) {
			if IsValidUDPMode(mode) {
				t.Fatalf("IsValidUDPMode(%q) = true", mode)
			}
			if _, _, err := ParseUDPModeStrict(mode); err == nil {
				t.Fatalf("ParseUDPModeStrict(%q) accepted an unknown raw value", mode)
			}
		})
	}
	kind, family, err := ParseUDPModeStrict("")
	if err != nil || kind != UDPProbeKindWireGuard || family != TCPAddressFamilyDual {
		t.Fatalf("empty legacy mode = %q/%q/%v", kind, family, err)
	}
	if got := NormalizeUDPProbeKind("wireguard"); got != UDPProbeKindWireGuard {
		t.Fatalf("NormalizeUDPProbeKind(wireguard) = %q", got)
	}
	if mode := ComposeUDPMode(UDPProbeKindDNS, TCPAddressFamily("garbage")); IsValidUDPMode(mode) {
		t.Fatalf("invalid family was normalized into valid mode %q", mode)
	}
}

func TestBuildNTPProbeQueryUsesVersion4AndNonzeroTimestamp(t *testing.T) {
	request, timestamp, err := buildNTPProbeQuery()
	if err != nil {
		t.Fatal(err)
	}
	if len(request) != 48 || request[0] != 0x23 {
		t.Fatalf("request header = %x, want a 48-byte version-4 client request", request)
	}
	if timestamp == 0 || binary.BigEndian.Uint64(request[40:48]) != timestamp {
		t.Fatalf("transmit timestamp = %d, request = %x", timestamp, request[40:48])
	}
}

func validNTPTestResponse(request []byte) []byte {
	response := make([]byte, 48)
	response[0] = 0x24
	response[1] = 2
	copy(response[24:32], request[40:48])
	copy(response[40:48], request[40:48])
	return response
}

func TestCheckUDPNTPValidationMatrix(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func([]byte)
		wantStatus  Status
		wantMessage string
	}{
		{name: "valid server response", wantStatus: StatusUp, wantMessage: "NTP response ok"},
		{name: "leap indicator unsynchronized", mutate: func(response []byte) { response[0] |= 0xc0 }, wantStatus: StatusDown, wantMessage: "LI=3"},
		{name: "stratum zero kiss of death", mutate: func(response []byte) { response[1] = 0 }, wantStatus: StatusDown, wantMessage: "stratum 0"},
		{name: "wrong originate timestamp", mutate: func(response []byte) { response[24] ^= 0xff }, wantStatus: StatusDown, wantMessage: "originate timestamp mismatch"},
		{name: "broadcast mode", mutate: func(response []byte) { response[0] = (response[0] &^ 0x07) | 5 }, wantStatus: StatusDown, wantMessage: "mode invalid"},
		{name: "zero transmit timestamp", mutate: func(response []byte) { clear(response[40:48]) }, wantStatus: StatusDown, wantMessage: "transmit timestamp is zero"},
		{name: "wrong version", mutate: func(response []byte) { response[0] = (response[0] &^ 0x38) | 0x18 }, wantStatus: StatusDown, wantMessage: "version invalid"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP4(t)
			serveUDPPacket(server, func(request []byte) []byte {
				response := validNTPTestResponse(request)
				if tc.mutate != nil {
					tc.mutate(response)
				}
				return response
			})
			result := checkUDPListener(server, "ntp", time.Second, "")
			if result.Status != tc.wantStatus || !strings.Contains(result.Message, tc.wantMessage) {
				t.Fatalf("result = %s (%s), want %s containing %q", result.Status, result.Message, tc.wantStatus, tc.wantMessage)
			}
		})
	}
}

func dialUDPTestClient(t *testing.T, server *net.UDPConn) *net.UDPConn {
	t.Helper()
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestCheckUDPWireGuardTimeoutAndTunnelANDSemantics(t *testing.T) {
	tests := []struct {
		name         string
		udpResponse  bool
		tunnelStatus int
		wantStatus   Status
		wantMessage  string
	}{
		{name: "UDP timeout stays down with succeeding tunnel", tunnelStatus: http.StatusNoContent, wantStatus: StatusDown, wantMessage: "no UDP response"},
		{name: "UDP response with failing tunnel is degraded", udpResponse: true, tunnelStatus: http.StatusInternalServerError, wantStatus: StatusDegraded, wantMessage: "tunnel probe failed"},
		{name: "UDP response and succeeding tunnel are up", udpResponse: true, tunnelStatus: http.StatusNoContent, wantStatus: StatusUp, wantMessage: "tunnel HTTP probe ok"},
		{name: "UDP response without tunnel is up", udpResponse: true, wantStatus: StatusUp, wantMessage: "tunnel unverified"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP4(t)
			serveUDPPacket(server, func([]byte) []byte {
				if tc.udpResponse {
					return []byte{0x42}
				}
				return nil
			})
			client := dialUDPTestClient(t, server)
			tunnelProbe := ""
			if tc.tunnelStatus != 0 {
				tunnel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.tunnelStatus)
				}))
				defer tunnel.Close()
				tunnelProbe = tunnel.URL
			}
			timeout := 2 * time.Second
			if !tc.udpResponse {
				timeout = 60 * time.Millisecond
			}
			startedAt := time.Now()
			result := checkUDPWireGuardLike(context.Background(), 1, startedAt.UTC(), client, startedAt, timeout, tunnelProbe)
			if result.Status != tc.wantStatus || !strings.Contains(result.Message, tc.wantMessage) {
				t.Fatalf("result = %s (%s), want %s containing %q", result.Status, result.Message, tc.wantStatus, tc.wantMessage)
			}
		})
	}
}

func TestUDPCheckCancellationInterruptsRead(t *testing.T) {
	server := listenUDP4(t)
	received := serveUDPPacket(server, func([]byte) []byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Result, 1)
	go func() {
		done <- UDPChecker{}.Check(ctx, Monitor{ID: 1, Kind: KindUDP, Target: server.LocalAddr().String(), TLSMode: "wireguard", Timeout: 5 * time.Second})
	}()

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("UDP probe was not received")
	}
	cancel()
	select {
	case result := <-done:
		if result.Status != StatusDown || !strings.Contains(result.Message, "check budget exhausted") {
			t.Fatalf("result = %s (%s), want down with an exhausted budget", result.Status, result.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not unblock the UDP read")
	}
}

func TestIsConnRefusedUnwrapsSyscallErrors(t *testing.T) {
	if !isConnRefused(fmt.Errorf("read failed: %w", syscall.ECONNREFUSED)) {
		t.Fatal("wrapped ECONNREFUSED was not recognized")
	}
	if isConnRefused(errors.New("connection refused")) {
		t.Fatal("a refusal-looking string without ECONNREFUSED must not be recognized")
	}
}
