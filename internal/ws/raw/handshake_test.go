package raw

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseHTTPRequest(t *testing.T) {
	raw := "GET /ws HTTP/1.1\r\n" +
		"Host: localhost:8080\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"\r\n"

	reader := bufio.NewReader(strings.NewReader(raw))
	req, err := ParseHTTPRequest(reader)
	if err != nil {
		t.Fatalf("ParseHTTPRequest: %v", err)
	}

	if req.Method != "GET" {
		t.Errorf("method: got %q, want GET", req.Method)
	}
	if req.Path != "/ws" {
		t.Errorf("path: got %q, want /ws", req.Path)
	}
	if req.Headers["upgrade"] != "websocket" {
		t.Errorf("upgrade header: got %q, want websocket", req.Headers["upgrade"])
	}
	if req.Headers["sec-websocket-key"] != "dGhlIHNhbXBsZSBub25jZQ==" {
		t.Errorf("key: got %q", req.Headers["sec-websocket-key"])
	}
}

func TestParseHTTPRequest_Malformed(t *testing.T) {
	raw := "INVALID\r\n\r\n"
	reader := bufio.NewReader(strings.NewReader(raw))
	_, err := ParseHTTPRequest(reader)
	if err == nil {
		t.Error("expected error for malformed request line")
	}
}
