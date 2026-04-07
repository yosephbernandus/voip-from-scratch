package sip

import (
	"fmt"
	"strings"
)

// SIP Methods — the verbs of the SIP protocol (RFC 3261 §7.1).
// Each method represents a different action in a VoIP call flow.
const (
	MethodRegister = "REGISTER" // "I'm here" — binds an address-of-record to a contact address
	MethodInvite   = "INVITE"   // "Let's talk" — initiates a call (session)
	MethodAck      = "ACK"      // "Got it" — confirms receipt of final response to INVITE
	MethodBye      = "BYE"      // "Goodbye" — terminates an active call
	MethodOptions  = "OPTIONS"  // "What can you do?" — capability query (often used as keepalive)
	MethodCancel   = "CANCEL"   // "Never mind" — cancels a pending INVITE (before answer)
)

// Message represents a SIP message — either a request or a response.
//
// SIP is a text-based protocol (like HTTP) that runs over UDP or TCP.
// Every SIP message has:
//   - A first line: request-line (requests) or status-line (responses)
//   - Headers: key-value pairs separated by \r\n
//   - An empty line (\r\n\r\n)
//   - An optional body (usually SDP for call setup)
//
// Key SIP headers and their purposes:
//
//	Via       — Return path for the response. Each proxy adds its own Via header,
//	            creating a breadcrumb trail. Responses follow the Via headers back
//	            in reverse order. The "branch" parameter is a transaction identifier.
//
//	From      — Logical sender (Address of Record). Identifies who initiated the
//	            request. The "tag" parameter helps identify the dialog.
//
//	To        — Logical recipient (Address of Record). The "tag" parameter is
//	            added by the recipient in the response, completing the dialog ID.
//
//	Call-ID   — Unique identifier for a dialog (call). Stays the same for all
//	            messages within a single call (INVITE → 200 OK → ACK → BYE).
//
//	CSeq      — Sequence number + method. Used to order requests within a dialog
//	            and match responses to requests: "314159 INVITE" means this is
//	            request #314159 and it's an INVITE.
//
//	Contact   — Current reachable address. Unlike From/To (which are logical
//	            identities), Contact says "you can reach me RIGHT NOW at this
//	            address". This changes when a user moves between networks.
type Message struct {
	IsRequest bool

	// Request fields
	Method     string // REGISTER, INVITE, ACK, BYE, OPTIONS, CANCEL
	RequestURI string // e.g., "sip:yoseph@192.168.1.100"

	// Response fields
	StatusCode   int
	ReasonPhrase string

	// Common fields
	Headers map[string]string
	Body    string
}

// Serialize converts a SIP message back to wire format.
//
// Request format:
//
//	INVITE sip:james@192.168.1.100 SIP/2.0\r\n
//	Via: SIP/2.0/UDP 192.168.1.50:5060;branch=z9hG4bK776\r\n
//	...\r\n
//	\r\n
//	<body>
//
// Response format:
//
//	SIP/2.0 200 OK\r\n
//	Via: SIP/2.0/UDP 192.168.1.50:5060;branch=z9hG4bK776\r\n
//	...\r\n
//	\r\n
//	<body>
func (m *Message) Serialize() []byte {
	var sb strings.Builder

	// First line: request-line or status-line
	if m.IsRequest {
		// Request-line: Method SP Request-URI SP SIP-Version CRLF
		fmt.Fprintf(&sb, "%s %s SIP/2.0\r\n", m.Method, m.RequestURI)
	} else {
		// Status-line: SIP-Version SP Status-Code SP Reason-Phrase CRLF
		fmt.Fprintf(&sb, "SIP/2.0 %d %s\r\n", m.StatusCode, m.ReasonPhrase)
	}

	// Headers — order matters for Via, but we use a simple map for this
	// educational implementation. Production SIP stacks preserve header order.
	for key, value := range m.Headers {
		fmt.Fprintf(&sb, "%s: %s\r\n", key, value)
	}

	// Update Content-Length to match the actual body
	if m.Body != "" {
		fmt.Fprintf(&sb, "Content-Length: %d\r\n", len(m.Body))
	} else if m.Headers["Content-Length"] == "" {
		sb.WriteString("Content-Length: 0\r\n")
	}

	// Empty line separating headers from body
	sb.WriteString("\r\n")

	// Body (typically SDP for INVITE)
	if m.Body != "" {
		sb.WriteString(m.Body)
	}

	return []byte(sb.String())
}

// NewResponse creates a SIP response from a request.
//
// SIP responses MUST copy certain headers from the request — this is how
// the response gets routed back to the sender:
//   - Via:     tells each proxy on the return path where to forward
//   - From:    identifies the original sender
//   - To:      identifies the original recipient
//   - Call-ID: correlates the response to the correct dialog
//   - CSeq:    matches the response to the specific request
//
// This header copying is fundamental to SIP — without it, responses would
// have no way to find their way back through proxy chains.
func NewResponse(req *Message, statusCode int, reason string) *Message {
	resp := &Message{
		IsRequest:    false,
		StatusCode:   statusCode,
		ReasonPhrase: reason,
		Headers:      make(map[string]string),
	}

	// Copy routing headers from the request
	copyHeaders := []string{"Via", "From", "To", "Call-ID", "CSeq"}
	for _, h := range copyHeaders {
		if v, ok := req.Headers[h]; ok {
			resp.Headers[h] = v
		}
	}

	return resp
}

// ExtractURI extracts a SIP URI from a display-name format.
//
// SIP addresses can appear in several forms:
//
//	"Yoseph" <sip:yoseph@host>     → sip:yoseph@host
//	<sip:yoseph@host>               → sip:yoseph@host
//	sip:yoseph@host                 → sip:yoseph@host
//
// The angle brackets delimit the URI when a display name is present.
// This is similar to email's "From: John Doe <john@example.com>" format.
func ExtractURI(contact string) string {
	// Look for angle bracket format: <uri>
	start := strings.IndexByte(contact, '<')
	end := strings.IndexByte(contact, '>')
	if start >= 0 && end > start {
		return contact[start+1 : end]
	}
	// No angle brackets — the whole string is the URI (possibly with parameters)
	// Strip any URI parameters after semicolon
	if idx := strings.IndexByte(contact, ';'); idx >= 0 {
		return strings.TrimSpace(contact[:idx])
	}
	return strings.TrimSpace(contact)
}

// ExtractUser extracts the username from a SIP URI.
//
//	sip:yoseph@host:5060  → yoseph
//	sip:yoseph@host       → yoseph
//	yoseph@host           → yoseph
//
// In SIP, the user part of the URI is the "Address of Record" (AOR) —
// the permanent identity, like a phone number. The host part tells you
// which domain is responsible for routing to that user.
func ExtractUser(uri string) string {
	// Strip "sip:" or "sips:" scheme prefix
	if idx := strings.Index(uri, ":"); idx >= 0 && (strings.HasPrefix(uri, "sip:") || strings.HasPrefix(uri, "sips:")) {
		uri = uri[idx+1:]
	}

	// Extract user part (before @)
	if idx := strings.IndexByte(uri, '@'); idx >= 0 {
		return uri[:idx]
	}
	return uri
}
