package sip

import (
	"testing"
)

func TestParseINVITE(t *testing.T) {
	raw := "INVITE sip:james@192.168.1.100 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 192.168.1.50:5060;branch=z9hG4bK776\r\n" +
		"From: \"Yoseph\" <sip:yoseph@192.168.1.50>;tag=1928301774\r\n" +
		"To: <sip:james@192.168.1.100>\r\n" +
		"Call-ID: a84b4c76e66710@192.168.1.50\r\n" +
		"CSeq: 314159 INVITE\r\n" +
		"Contact: <sip:yoseph@192.168.1.50:5060>\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: 5\r\n" +
		"\r\n" +
		"hello"

	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if !msg.IsRequest {
		t.Error("expected request")
	}
	if msg.Method != "INVITE" {
		t.Errorf("method: got %q, want INVITE", msg.Method)
	}
	if msg.RequestURI != "sip:james@192.168.1.100" {
		t.Errorf("URI: got %q", msg.RequestURI)
	}
	if msg.Headers["Call-ID"] != "a84b4c76e66710@192.168.1.50" {
		t.Errorf("Call-ID: got %q", msg.Headers["Call-ID"])
	}
	if msg.Body != "hello" {
		t.Errorf("body: got %q, want %q", msg.Body, "hello")
	}
}

func TestParseResponse(t *testing.T) {
	raw := "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP 192.168.1.50:5060;branch=z9hG4bK776\r\n" +
		"From: \"Yoseph\" <sip:yoseph@192.168.1.50>;tag=1928301774\r\n" +
		"To: <sip:james@192.168.1.100>;tag=93810874\r\n" +
		"Call-ID: a84b4c76e66710@192.168.1.50\r\n" +
		"CSeq: 314159 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if msg.IsRequest {
		t.Error("expected response")
	}
	if msg.StatusCode != 200 {
		t.Errorf("status: got %d, want 200", msg.StatusCode)
	}
	if msg.ReasonPhrase != "OK" {
		t.Errorf("reason: got %q, want OK", msg.ReasonPhrase)
	}
}

func TestCompactHeaders(t *testing.T) {
	raw := "REGISTER sip:host SIP/2.0\r\n" +
		"v: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK123\r\n" +
		"f: <sip:alice@host>;tag=abc\r\n" +
		"t: <sip:alice@host>\r\n" +
		"i: call123@host\r\n" +
		"m: <sip:alice@10.0.0.1:5060>\r\n" +
		"l: 0\r\n" +
		"\r\n"

	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if msg.Headers["Via"] == "" {
		t.Error("compact 'v' not expanded to Via")
	}
	if msg.Headers["From"] == "" {
		t.Error("compact 'f' not expanded to From")
	}
	if msg.Headers["Call-ID"] == "" {
		t.Error("compact 'i' not expanded to Call-ID")
	}
	if msg.Headers["Contact"] == "" {
		t.Error("compact 'm' not expanded to Contact")
	}
}

func TestSerializeRoundTrip(t *testing.T) {
	raw := "REGISTER sip:host SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060\r\n" +
		"From: <sip:alice@host>\r\n" +
		"To: <sip:alice@host>\r\n" +
		"Call-ID: call123\r\n" +
		"CSeq: 1 REGISTER\r\n" +
		"\r\n"

	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	serialized := msg.Serialize()
	msg2, err := Parse(serialized)
	if err != nil {
		t.Fatalf("Parse round-trip: %v", err)
	}

	if msg2.Method != msg.Method {
		t.Errorf("method: got %q, want %q", msg2.Method, msg.Method)
	}
	if msg2.Headers["Call-ID"] != msg.Headers["Call-ID"] {
		t.Errorf("Call-ID: got %q, want %q", msg2.Headers["Call-ID"], msg.Headers["Call-ID"])
	}
}

func TestExtractURI(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{`"Yoseph" <sip:yoseph@host>`, "sip:yoseph@host"},
		{"<sip:yoseph@host>", "sip:yoseph@host"},
		{"sip:yoseph@host", "sip:yoseph@host"},
		{"<sip:yoseph@host>;expires=3600", "sip:yoseph@host"},
	}

	for _, tt := range tests {
		got := ExtractURI(tt.input)
		if got != tt.want {
			t.Errorf("ExtractURI(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestExtractUser(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"sip:yoseph@host:5060", "yoseph"},
		{"sip:yoseph@host", "yoseph"},
		{"sips:yoseph@host", "yoseph"},
		{"yoseph@host", "yoseph"},
	}

	for _, tt := range tests {
		got := ExtractUser(tt.input)
		if got != tt.want {
			t.Errorf("ExtractUser(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
