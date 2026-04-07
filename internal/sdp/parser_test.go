package sdp

import (
	"strings"
	"testing"
)

func TestParseSDP(t *testing.T) {
	raw := "v=0\r\n" +
		"o=yoseph 2890844526 2890844526 IN IP4 192.168.1.50\r\n" +
		"s=VoIP Call\r\n" +
		"c=IN IP4 192.168.1.50\r\n" +
		"t=0 0\r\n" +
		"m=audio 49170 RTP/AVP 0 8 96\r\n" +
		"a=rtpmap:0 PCMU/8000\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:96 opus/48000/2\r\n" +
		"a=sendrecv\r\n"

	session, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if session.Version != 0 {
		t.Errorf("version: got %d, want 0", session.Version)
	}
	if session.Origin.Username != "yoseph" {
		t.Errorf("origin user: got %q", session.Origin.Username)
	}
	if session.SessionName != "VoIP Call" {
		t.Errorf("session name: got %q", session.SessionName)
	}
	if session.Connection.Address != "192.168.1.50" {
		t.Errorf("connection: got %q", session.Connection.Address)
	}

	if len(session.Media) != 1 {
		t.Fatalf("media count: got %d, want 1", len(session.Media))
	}

	media := session.Media[0]
	if media.Type != "audio" {
		t.Errorf("media type: got %q", media.Type)
	}
	if media.Port != 49170 {
		t.Errorf("port: got %d", media.Port)
	}
	if len(media.PayloadTypes) != 3 {
		t.Errorf("payload types: got %v, want [0 8 96]", media.PayloadTypes)
	}

	// Check codec parsing
	if len(media.Codecs) != 3 {
		t.Fatalf("codecs: got %d, want 3", len(media.Codecs))
	}

	pcmu := media.Codecs[0]
	if pcmu.Name != "PCMU" || pcmu.ClockRate != 8000 {
		t.Errorf("PCMU codec: got %+v", pcmu)
	}

	opus := media.Codecs[2]
	if opus.Name != "opus" || opus.ClockRate != 48000 || opus.Channels != 2 {
		t.Errorf("Opus codec: got %+v", opus)
	}
}

func TestBuildSDP(t *testing.T) {
	session := &Session{
		Version: 0,
		Origin: Origin{
			Username: "yoseph", SessionID: "123", SessionVersion: "1",
			NetType: "IN", AddrType: "IP4", Address: "192.168.1.50",
		},
		SessionName: "Test",
		Connection:  Connection{NetType: "IN", AddrType: "IP4", Address: "192.168.1.50"},
		Timing:      Timing{Start: 0, Stop: 0},
		Media: []Media{{
			Type:         "audio",
			Port:         49170,
			Protocol:     "RTP/AVP",
			PayloadTypes: []int{0},
			Codecs:       []Codec{{PayloadType: 0, Name: "PCMU", ClockRate: 8000, Channels: 1}},
			Attributes:   []string{"sendrecv"},
		}},
	}

	result := Build(session)

	if !strings.Contains(result, "v=0") {
		t.Error("missing v= line")
	}
	if !strings.Contains(result, "m=audio 49170 RTP/AVP 0") {
		t.Error("missing m= line")
	}
	if !strings.Contains(result, "a=rtpmap:0 PCMU/8000") {
		t.Error("missing rtpmap")
	}
	if !strings.Contains(result, "a=sendrecv") {
		t.Error("missing sendrecv")
	}
}
