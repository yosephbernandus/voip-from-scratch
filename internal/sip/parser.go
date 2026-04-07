package sip

import (
	"fmt"
	"strconv"
	"strings"
)

// compactHeaders maps SIP compact header forms to their full names.
//
// SIP supports compact (single-letter) header names to save space.
// This matters because SIP often runs over UDP, where messages should
// fit within a single datagram to avoid IP fragmentation. On Ethernet,
// the MTU is typically 1500 bytes, and after IP (20 bytes) and UDP (8 bytes)
// headers, you have ~1472 bytes for the SIP message. Compact headers can
// save 50+ bytes in a typical INVITE.
//
// RFC 3261 §7.3.3 defines these compact forms:
var compactHeaders = map[string]string{
	"v": "Via",
	"f": "From",
	"t": "To",
	"i": "Call-ID",
	"m": "Contact",
	"l": "Content-Length",
	"c": "Content-Type",
}

// Parse takes raw SIP bytes (typically from a UDP datagram) and returns
// a structured Message.
//
// SIP message format:
//
//	<start-line>\r\n        ← request-line or status-line
//	<header>: <value>\r\n   ← repeated for each header
//	\r\n                    ← empty line marks end of headers
//	<body>                  ← optional (usually SDP)
//
// The start line determines whether this is a request or response:
//   - Request:  "INVITE sip:james@host SIP/2.0"
//   - Response: "SIP/2.0 200 OK"
//
// We detect responses by checking if the line starts with "SIP/".
func Parse(data []byte) (*Message, error) {
	text := string(data)

	// Split headers and body at the blank line.
	// SIP uses \r\n\r\n, but we also handle \n\n for robustness
	// (some implementations are sloppy about CR).
	var headerSection, body string
	if idx := strings.Index(text, "\r\n\r\n"); idx >= 0 {
		headerSection = text[:idx]
		body = text[idx+4:]
	} else if idx := strings.Index(text, "\n\n"); idx >= 0 {
		headerSection = text[:idx]
		body = text[idx+2:]
	} else {
		// No blank line — entire message is headers (no body)
		headerSection = text
	}

	// Split into lines
	lines := strings.Split(headerSection, "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty SIP message")
	}

	// Clean up the first line (remove trailing \r if present)
	firstLine := strings.TrimRight(lines[0], "\r")

	msg := &Message{
		Headers: make(map[string]string),
		Body:    strings.TrimRight(body, "\x00"), // trim null bytes from UDP padding
	}

	// Determine if this is a request or response by checking the first line.
	// Responses start with "SIP/2.0", requests start with a method name.
	if strings.HasPrefix(firstLine, "SIP/") {
		// Response status-line: "SIP/2.0 200 OK"
		msg.IsRequest = false
		parts := strings.SplitN(firstLine, " ", 3)
		if len(parts) < 3 {
			return nil, fmt.Errorf("malformed status line: %q", firstLine)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid status code: %q", parts[1])
		}
		msg.StatusCode = code
		msg.ReasonPhrase = parts[2]
	} else {
		// Request-line: "INVITE sip:james@host SIP/2.0"
		msg.IsRequest = true
		parts := strings.SplitN(firstLine, " ", 3)
		if len(parts) < 3 {
			return nil, fmt.Errorf("malformed request line: %q", firstLine)
		}
		msg.Method = parts[0]
		msg.RequestURI = parts[1]
	}

	// Parse headers (lines 1+)
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")

		// Handle header folding: if a line starts with whitespace, it's a
		// continuation of the previous header value (RFC 3261 §7.3.1).
		// This is rare in practice but required for conformance.
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			// Fold onto previous header — this is a simplified implementation
			continue
		}

		colonIdx := strings.IndexByte(line, ':')
		if colonIdx < 0 {
			continue
		}

		name := strings.TrimSpace(line[:colonIdx])
		value := strings.TrimSpace(line[colonIdx+1:])

		// Expand compact header forms to their full names
		if full, ok := compactHeaders[strings.ToLower(name)]; ok {
			name = full
		}

		msg.Headers[name] = value
	}

	return msg, nil
}
