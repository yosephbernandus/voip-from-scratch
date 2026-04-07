package sdp

import (
	"fmt"
	"strconv"
	"strings"
)

// Session represents a complete SDP session description (RFC 4566).
//
// SDP (Session Description Protocol) describes multimedia sessions — what
// codecs to use, where to send media, and session metadata. In VoIP, SDP
// is carried inside SIP messages (the body of INVITE and 200 OK) and
// WebRTC offers/answers.
//
// SDP uses a compact line-based format where each line is:
//
//	<type>=<value>
//
// The type is a single character. Lines are ordered:
//
//	v= (version, always 0)
//	o= (origin — who created the session)
//	s= (session name)
//	c= (connection — where to send media)
//	t= (timing — when the session is active)
//	m= (media — one per stream: audio, video, etc.)
//	a= (attributes — codec details, direction, ICE candidates, etc.)
//
// Lines after m= belong to that media section until the next m= line.
type Session struct {
	Version     int        // v= (always 0 in practice)
	Origin      Origin     // o= (session creator info)
	SessionName string     // s= (human-readable name)
	Connection  Connection // c= (where to send media)
	Timing      Timing     // t= (session start/stop times)
	Media       []Media    // m= lines with their attributes
}

// Origin describes who created the session (o= line).
//
// Format: o=<username> <sess-id> <sess-version> <nettype> <addrtype> <addr>
// Example: o=yoseph 2890844526 2890844526 IN IP4 192.168.1.50
//
// The session-id and session-version are numeric identifiers. When SDP
// is renegotiated (e.g., adding video to an audio call), the session-version
// increments while session-id stays the same.
type Origin struct {
	Username       string
	SessionID      string
	SessionVersion string
	NetType        string // "IN" (Internet)
	AddrType       string // "IP4" or "IP6"
	Address        string
}

// Connection describes where media should be sent (c= line).
//
// Format: c=<nettype> <addrtype> <connection-address>
// Example: c=IN IP4 192.168.1.50
//
// In WebRTC, the c= line is often "0.0.0.0" because the actual addresses
// come from ICE candidates (a=candidate lines).
type Connection struct {
	NetType  string
	AddrType string
	Address  string
}

// Timing describes when the session is active (t= line).
//
// Format: t=<start-time> <stop-time>
// Example: t=0 0  (0 0 = "permanent" — no scheduled start/end)
//
// Times are in NTP format (seconds since 1900-01-01), but 0 means unbounded.
type Timing struct {
	Start uint64
	Stop  uint64
}

// Media describes a single media stream (m= line and its attributes).
//
// Format: m=<media> <port> <proto> <fmt> ...
// Example: m=audio 49170 RTP/AVP 0 8 96
//
// The format numbers (0, 8, 96) are RTP payload types that reference codecs.
// Standard payload types are defined in RFC 3551:
//
//	PT 0:   PCMU (G.711 μ-law) — 8000 Hz, used in North America/Japan PSTN
//	PT 8:   PCMA (G.711 A-law) — 8000 Hz, used in Europe/international PSTN
//	PT 9:   G.722              — 16000 Hz, HD voice
//	PT 96+: Dynamic            — assigned per-session via a=rtpmap
//
// Dynamic payload types (96-127) are used for modern codecs like Opus.
// The a=rtpmap attribute maps the number to a codec:
//
//	a=rtpmap:96 opus/48000/2  → PT 96 = Opus codec, 48kHz, 2 channels
//
// This is why WebRTC↔PSTN bridging requires transcoding: browsers use Opus
// at 48kHz while the phone network uses PCMU/PCMA at 8kHz.
type Media struct {
	Type         string   // "audio", "video", "application"
	Port         int      // port number for media (0 = stream rejected)
	Protocol     string   // "RTP/AVP", "RTP/SAVPF", "UDP/TLS/RTP/SAVPF"
	PayloadTypes []int    // RTP payload type numbers
	Codecs       []Codec  // parsed from a=rtpmap lines
	Attributes   []string // other a= lines (sendrecv, candidate, etc.)
}

// Codec describes an RTP codec mapping parsed from a=rtpmap.
//
// Format: a=rtpmap:<payload-type> <encoding>/<clock-rate>[/<channels>]
// Example: a=rtpmap:96 opus/48000/2
type Codec struct {
	PayloadType int
	Name        string // "PCMU", "PCMA", "opus", "telephone-event"
	ClockRate   int    // 8000, 48000, etc.
	Channels    int    // 1, 2 (0 means unspecified = 1)
}

// Parse takes raw SDP text and returns a structured Session.
//
// SDP is parsed line by line. Each line starts with a single character
// type followed by '='. The parser maintains a "current media section"
// pointer — any a= lines after an m= line belong to that media section.
func Parse(data string) (*Session, error) {
	session := &Session{}
	var currentMedia *Media

	lines := strings.Split(data, "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 || line[1] != '=' {
			continue
		}

		lineType := line[0]
		value := line[2:]

		switch lineType {
		case 'v':
			// Version — always 0. There is no SDP v2.
			v, err := strconv.Atoi(value)
			if err != nil {
				return nil, fmt.Errorf("invalid version: %q", value)
			}
			session.Version = v

		case 'o':
			// Origin: o=<user> <sess-id> <sess-ver> <nettype> <addrtype> <addr>
			parts := strings.Fields(value)
			if len(parts) >= 6 {
				session.Origin = Origin{
					Username:       parts[0],
					SessionID:      parts[1],
					SessionVersion: parts[2],
					NetType:        parts[3],
					AddrType:       parts[4],
					Address:        parts[5],
				}
			}

		case 's':
			session.SessionName = value

		case 'c':
			// Connection: c=<nettype> <addrtype> <address>
			parts := strings.Fields(value)
			if len(parts) >= 3 {
				session.Connection = Connection{
					NetType:  parts[0],
					AddrType: parts[1],
					Address:  parts[2],
				}
			}

		case 't':
			// Timing: t=<start> <stop>
			parts := strings.Fields(value)
			if len(parts) >= 2 {
				start, _ := strconv.ParseUint(parts[0], 10, 64)
				stop, _ := strconv.ParseUint(parts[1], 10, 64)
				session.Timing = Timing{Start: start, Stop: stop}
			}

		case 'm':
			// Media: m=<type> <port> <proto> <fmt> [<fmt>...]
			// Each m= line starts a new media section. All subsequent a= lines
			// belong to this section until the next m= line.
			parts := strings.Fields(value)
			if len(parts) < 3 {
				continue
			}
			port, _ := strconv.Atoi(parts[1])
			media := Media{
				Type:     parts[0],
				Port:     port,
				Protocol: parts[2],
			}
			// Parse payload type numbers (remaining fields)
			for _, pt := range parts[3:] {
				if num, err := strconv.Atoi(pt); err == nil {
					media.PayloadTypes = append(media.PayloadTypes, num)
				}
			}
			session.Media = append(session.Media, media)
			currentMedia = &session.Media[len(session.Media)-1]

		case 'a':
			// Attribute — these belong to the current media section (if any)
			if currentMedia == nil {
				continue // session-level attribute, skip for now
			}

			if strings.HasPrefix(value, "rtpmap:") {
				// a=rtpmap:<PT> <encoding>/<clock-rate>[/<channels>]
				// Example: a=rtpmap:96 opus/48000/2
				codec, err := parseRtpmap(value[7:]) // skip "rtpmap:"
				if err == nil {
					currentMedia.Codecs = append(currentMedia.Codecs, codec)
				}
			} else {
				currentMedia.Attributes = append(currentMedia.Attributes, value)
			}
		}
	}

	return session, nil
}

// parseRtpmap parses the value portion of an a=rtpmap line.
//
// Format: <payload-type> <encoding>/<clock-rate>[/<channels>]
// Examples:
//
//	"0 PCMU/8000"        → PT=0, Name=PCMU, Rate=8000, Channels=1
//	"96 opus/48000/2"    → PT=96, Name=opus, Rate=48000, Channels=2
func parseRtpmap(value string) (Codec, error) {
	// Split at space: "96" and "opus/48000/2"
	parts := strings.SplitN(value, " ", 2)
	if len(parts) != 2 {
		return Codec{}, fmt.Errorf("invalid rtpmap: %q", value)
	}

	pt, err := strconv.Atoi(parts[0])
	if err != nil {
		return Codec{}, fmt.Errorf("invalid payload type: %q", parts[0])
	}

	// Split codec spec: "opus/48000/2" → ["opus", "48000", "2"]
	codecParts := strings.Split(parts[1], "/")
	if len(codecParts) < 2 {
		return Codec{}, fmt.Errorf("invalid codec spec: %q", parts[1])
	}

	clockRate, err := strconv.Atoi(codecParts[1])
	if err != nil {
		return Codec{}, fmt.Errorf("invalid clock rate: %q", codecParts[1])
	}

	channels := 1
	if len(codecParts) >= 3 {
		if ch, err := strconv.Atoi(codecParts[2]); err == nil {
			channels = ch
		}
	}

	return Codec{
		PayloadType: pt,
		Name:        codecParts[0],
		ClockRate:   clockRate,
		Channels:    channels,
	}, nil
}

// Build generates SDP text from a Session struct.
//
// The output follows the mandatory line ordering defined in RFC 4566 §5:
// v=, o=, s=, c=, t=, then m= sections with their a= attributes.
func Build(s *Session) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "v=%d\r\n", s.Version)
	fmt.Fprintf(&sb, "o=%s %s %s %s %s %s\r\n",
		s.Origin.Username, s.Origin.SessionID, s.Origin.SessionVersion,
		s.Origin.NetType, s.Origin.AddrType, s.Origin.Address)
	fmt.Fprintf(&sb, "s=%s\r\n", s.SessionName)
	fmt.Fprintf(&sb, "c=%s %s %s\r\n",
		s.Connection.NetType, s.Connection.AddrType, s.Connection.Address)
	fmt.Fprintf(&sb, "t=%d %d\r\n", s.Timing.Start, s.Timing.Stop)

	for _, m := range s.Media {
		// m=<type> <port> <proto> <payload-types...>
		pts := make([]string, len(m.PayloadTypes))
		for i, pt := range m.PayloadTypes {
			pts[i] = strconv.Itoa(pt)
		}
		fmt.Fprintf(&sb, "m=%s %d %s %s\r\n",
			m.Type, m.Port, m.Protocol, strings.Join(pts, " "))

		// a=rtpmap lines for each codec
		for _, c := range m.Codecs {
			if c.Channels > 1 {
				fmt.Fprintf(&sb, "a=rtpmap:%d %s/%d/%d\r\n",
					c.PayloadType, c.Name, c.ClockRate, c.Channels)
			} else {
				fmt.Fprintf(&sb, "a=rtpmap:%d %s/%d\r\n",
					c.PayloadType, c.Name, c.ClockRate)
			}
		}

		// Other attributes
		for _, attr := range m.Attributes {
			fmt.Fprintf(&sb, "a=%s\r\n", attr)
		}
	}

	return sb.String()
}
