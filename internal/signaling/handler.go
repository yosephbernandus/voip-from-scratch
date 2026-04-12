package signaling

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"voip-from-scratch/internal/ws"
)

// Signaling message types — these map conceptually to SIP methods:
//
//	"register" → SIP REGISTER  (I'm here, this is where you can reach me)
//	"invite"   → SIP INVITE    (I want to call you, here's my SDP offer)
//	"answer"   → SIP 200 OK    (I accept the call, here's my SDP answer)
//	"ice"      → No SIP equiv  (WebRTC NAT traversal — SIP uses SDP c= line instead)
//	"bye"      → SIP BYE       (I'm hanging up)
//	"reject"   → SIP 603 Decline (I don't want to answer)

// SignalingMessage is the envelope for all messages over the WebSocket.
// The "type" field determines which other fields are relevant.
type SignalingMessage struct {
	Type     string          `json:"type"`
	Username string          `json:"username,omitempty"`
	Target   string          `json:"target,omitempty"`
	SDP      string          `json:"sdp,omitempty"`
	CallID   string          `json:"call_id,omitempty"`
	Users    []string        `json:"users,omitempty"`
	Message  string          `json:"message,omitempty"`
	Code     int             `json:"code,omitempty"`

	// ICE candidate — passed through opaquely to the peer
	Candidate json.RawMessage `json:"candidate,omitempty"`
}

// CallDialog tracks the state of an active call.
//
// In SIP, a "dialog" is established by an INVITE transaction and identified
// by the combination of Call-ID + From-tag + To-tag. The dialog tracks the
// state of the call from ringing through active to ended.
//
// Our simplified version uses just the call_id as the key.
type CallDialog struct {
	CallID    string
	Caller    string
	Callee    string
	State     string // "ringing", "active", "ended"
	StartedAt time.Time
}

// Handler manages WebSocket signaling — routing messages between users
// and tracking call state.
type Handler struct {
	registry *Registry
	logger   *log.Logger

	dialogMu sync.Mutex
	dialogs  map[string]*CallDialog // keyed by call_id
}

// NewHandler creates a signaling handler.
func NewHandler(registry *Registry, logger *log.Logger) *Handler {
	return &Handler{
		registry: registry,
		logger:   logger,
		dialogs:  make(map[string]*CallDialog),
	}
}

// HandleConnection runs the message processing loop for a single WebSocket
// connection. It blocks until the connection is closed.
//
// This is the core of our signaling server: read JSON messages from the
// WebSocket, dispatch by type, and forward to the appropriate peer.
// When the connection drops, we clean up the user's state.
func (h *Handler) HandleConnection(conn *ws.Conn) {
	var username string

	// Cleanup on disconnect: unregister the user and notify others.
	// This fires whether the connection ends cleanly (Close frame) or
	// abruptly (TCP reset, network failure).
	defer func() {
		if username != "" {
			h.registry.Unregister(username)
			h.logger.Printf("[SIGNALING] %s disconnected", username)

			// Broadcast user_offline to remaining users
			offline, _ := json.Marshal(SignalingMessage{
				Type:     "user_offline",
				Username: username,
			})
			h.registry.Broadcast(username, offline)

			// Clean up any active calls involving this user
			h.cleanupDialogs(username)
		}
		conn.Close()
	}()

	for {
		data, err := conn.ReadMessage()
		if err != nil {
			if username != "" {
				h.logger.Printf("[SIGNALING] %s disconnected: %v", username, err)
			} else {
				h.logger.Printf("[SIGNALING] connection from %s failed before register: %v", conn.RemoteAddr(), err)
			}
			return
		}

		var msg SignalingMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			h.sendError(conn, 400, "invalid JSON")
			continue
		}

		switch msg.Type {
		case "register":
			username = msg.Username
			if username == "" {
				h.sendError(conn, 400, "username required")
				continue
			}
			h.handleRegister(username, conn)

		case "invite":
			if username == "" {
				h.sendError(conn, 401, "not registered")
				continue
			}
			h.handleInvite(username, &msg)

		case "answer":
			if username == "" {
				h.sendError(conn, 401, "not registered")
				continue
			}
			h.handleAnswer(username, &msg)

		case "ice":
			if username == "" {
				h.sendError(conn, 401, "not registered")
				continue
			}
			h.handleICE(username, &msg)

		case "bye":
			if username == "" {
				h.sendError(conn, 401, "not registered")
				continue
			}
			h.handleBye(username, &msg)

		case "reject":
			if username == "" {
				h.sendError(conn, 401, "not registered")
				continue
			}
			h.handleReject(username, &msg)

		default:
			h.sendError(conn, 400, fmt.Sprintf("unknown message type: %q", msg.Type))
		}
	}
}

// handleRegister processes a register message.
// Stores the user in the registry, sends back the list of online users,
// and broadcasts the new user's presence to everyone else.
func (h *Handler) handleRegister(username string, conn *ws.Conn) {
	others := h.registry.Register(username, conn, "")
	h.logger.Printf("[SIGNALING] %s registered (%d other users online)", username, len(others))

	// Send registration confirmation with list of other online users
	resp, _ := json.Marshal(SignalingMessage{
		Type:  "registered",
		Users: others,
	})
	conn.WriteText(resp)

	// Broadcast user_online to everyone else
	online, _ := json.Marshal(SignalingMessage{
		Type:     "user_online",
		Username: username,
	})
	h.registry.Broadcast(username, online)
}

// handleInvite forwards an INVITE (call offer) to the target user.
//
// This is the signaling equivalent of SIP INVITE: the caller says
// "I want to talk to <target>, here's my SDP offer (codec capabilities,
// ICE candidates, etc.)". We forward it to the target's WebSocket.
//
// If the target is not online, we send back an error (equivalent to
// SIP 404 Not Found).
func (h *Handler) handleInvite(caller string, msg *SignalingMessage) {
	target := h.registry.Lookup(msg.Target)
	if target == nil {
		if reg := h.registry.Lookup(caller); reg != nil {
			h.sendError(reg.Conn, 404, fmt.Sprintf("user %q not found", msg.Target))
		}
		return
	}

	// Create a call dialog to track this call's state
	if msg.CallID != "" {
		h.dialogMu.Lock()
		h.dialogs[msg.CallID] = &CallDialog{
			CallID:    msg.CallID,
			Caller:    caller,
			Callee:    msg.Target,
			State:     "ringing",
			StartedAt: time.Now(),
		}
		h.dialogMu.Unlock()
	}

	h.logger.Printf("[SIGNALING] %s → INVITE → %s (call_id: %s)", caller, msg.Target, msg.CallID)

	// Log the SDP offer — this shows everything yoseph's browser is proposing
	if msg.SDP != "" {
		h.logSDP(fmt.Sprintf("OFFER from %s to %s", caller, msg.Target), msg.SDP)
	}

	// Forward the invite to the target, replacing the sender info
	forward, _ := json.Marshal(SignalingMessage{
		Type:     "invite",
		Username: caller,
		SDP:      msg.SDP,
		CallID:   msg.CallID,
	})
	target.Conn.WriteText(forward)
}

// handleAnswer forwards the SDP answer back to the caller.
//
// This completes the offer/answer exchange:
// 1. Caller sent INVITE with SDP offer → forwarded to callee
// 2. Callee sends ANSWER with SDP answer → forwarded to caller (this function)
//
// After both sides have each other's SDP, they can establish the WebRTC
// peer connection and begin exchanging media directly (peer-to-peer).
func (h *Handler) handleAnswer(answerer string, msg *SignalingMessage) {
	target := h.registry.Lookup(msg.Target)
	if target == nil {
		return
	}

	// Update dialog state to active
	if msg.CallID != "" {
		h.dialogMu.Lock()
		if dialog, ok := h.dialogs[msg.CallID]; ok {
			dialog.State = "active"
		}
		h.dialogMu.Unlock()
	}

	h.logger.Printf("[SIGNALING] %s → ANSWER → %s (call_id: %s)", answerer, msg.Target, msg.CallID)

	// Log the SDP answer — this shows what james's browser agreed to
	if msg.SDP != "" {
		h.logSDP(fmt.Sprintf("ANSWER from %s to %s", answerer, msg.Target), msg.SDP)
	}

	forward, _ := json.Marshal(SignalingMessage{
		Type:     "answer",
		Username: answerer,
		SDP:      msg.SDP,
		CallID:   msg.CallID,
	})
	target.Conn.WriteText(forward)
}

// handleICE forwards an ICE candidate to the peer.
//
// ICE (Interactive Connectivity Establishment) is how WebRTC discovers
// the best network path between two browsers. Each browser discovers
// its own candidate addresses (local IP, STUN-reflected public IP,
// TURN relay) and sends them to the peer via the signaling server.
//
// There's no SIP equivalent for ICE trickling — in traditional SIP,
// all candidates are bundled in the SDP body. WebRTC "trickles" them
// one by one as they're discovered, which is faster because the
// connectivity checks can start while candidates are still being gathered.
func (h *Handler) handleICE(sender string, msg *SignalingMessage) {
	// Log the ICE candidate being forwarded
	h.logger.Printf("[ICE] %s → %s: %s", sender, msg.Target, string(msg.Candidate))

	target := h.registry.Lookup(msg.Target)
	if target == nil {
		return
	}

	forward, _ := json.Marshal(SignalingMessage{
		Type:      "ice",
		Username:  sender,
		Candidate: msg.Candidate,
	})
	target.Conn.WriteText(forward)
}

// handleBye terminates a call.
// In SIP, BYE ends an established dialog. Only the participants of a
// call can send BYE — unlike CANCEL, which cancels a pending INVITE.
func (h *Handler) handleBye(sender string, msg *SignalingMessage) {
	target := h.registry.Lookup(msg.Target)

	// Update dialog state
	if msg.CallID != "" {
		h.dialogMu.Lock()
		if dialog, ok := h.dialogs[msg.CallID]; ok {
			dialog.State = "ended"
		}
		h.dialogMu.Unlock()
	}

	h.logger.Printf("[SIGNALING] %s → BYE → %s (call_id: %s)", sender, msg.Target, msg.CallID)

	if target != nil {
		forward, _ := json.Marshal(SignalingMessage{
			Type:     "bye",
			Username: sender,
			CallID:   msg.CallID,
		})
		target.Conn.WriteText(forward)
	}
}

// handleReject declines an incoming call.
// Equivalent to SIP 603 Decline — the callee doesn't want to answer.
func (h *Handler) handleReject(sender string, msg *SignalingMessage) {
	target := h.registry.Lookup(msg.Target)

	if msg.CallID != "" {
		h.dialogMu.Lock()
		if dialog, ok := h.dialogs[msg.CallID]; ok {
			dialog.State = "ended"
		}
		h.dialogMu.Unlock()
	}

	h.logger.Printf("[SIGNALING] %s → REJECT → %s (call_id: %s)", sender, msg.Target, msg.CallID)

	if target != nil {
		forward, _ := json.Marshal(SignalingMessage{
			Type:     "rejected",
			Username: sender,
			CallID:   msg.CallID,
		})
		target.Conn.WriteText(forward)
	}
}

// cleanupDialogs removes all active dialogs involving a user who disconnected.
func (h *Handler) cleanupDialogs(username string) {
	h.dialogMu.Lock()
	defer h.dialogMu.Unlock()

	for id, dialog := range h.dialogs {
		if dialog.Caller == username || dialog.Callee == username {
			dialog.State = "ended"

			// Notify the other party that the call ended
			var other string
			if dialog.Caller == username {
				other = dialog.Callee
			} else {
				other = dialog.Caller
			}

			if reg := h.registry.Lookup(other); reg != nil {
				bye, _ := json.Marshal(SignalingMessage{
					Type:     "bye",
					Username: username,
					CallID:   id,
				})
				reg.Conn.WriteText(bye)
			}

			delete(h.dialogs, id)
		}
	}
}

// sendError sends an error message back to a connection.
func (h *Handler) sendError(conn *ws.Conn, code int, message string) {
	resp, _ := json.Marshal(SignalingMessage{
		Type:    "error",
		Code:    code,
		Message: message,
	})
	conn.WriteText(resp)
}

// logSDP parses an SDP body and logs each field with an educational explanation.
//
// SDP (Session Description Protocol, RFC 4566) is a text format that describes
// a multimedia session. Each line starts with a single letter, an equals sign,
// and the value: "x=value". The letter determines the meaning.
//
// SDP is NOT a protocol — it's a data format. It gets carried inside other
// protocols: inside SIP bodies, inside WebSocket JSON messages, etc.
func (h *Handler) logSDP(label string, sdp string) {
	h.logger.Printf("[SDP] ──── %s ────", label)

	lines := strings.Split(sdp, "\r\n")
	if len(lines) <= 1 {
		// Try Unix-style line endings
		lines = strings.Split(sdp, "\n")
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Each SDP line is "type=value" where type is a single character
		if len(line) < 2 || line[1] != '=' {
			continue
		}

		lineType := line[0]
		value := line[2:]

		switch lineType {
		case 'v':
			// v=0
			// SDP version. Always 0 — the only version that exists.
			h.logger.Printf("[SDP]   v=%s  (SDP version — always 0)", value)

		case 'o':
			// o=- 123456789 2 IN IP4 127.0.0.1
			// Origin: who created this session.
			//   Format: username sess-id sess-version nettype addrtype address
			//   The "-" username means anonymous.
			//   sess-id is a unique number for this session.
			//   sess-version increments when the SDP is modified (re-INVITE).
			parts := strings.Fields(value)
			if len(parts) >= 6 {
				h.logger.Printf("[SDP]   o=%s  (origin: user=%s sess-id=%s version=%s addr=%s)",
					value, parts[0], parts[1], parts[2], parts[5])
			} else {
				h.logger.Printf("[SDP]   o=%s  (origin line)", value)
			}

		case 's':
			// s=-
			// Session name. Usually "-" (no name) in WebRTC.
			h.logger.Printf("[SDP]   s=%s  (session name)", value)

		case 't':
			// t=0 0
			// Timing: start-time stop-time (0 0 = permanent/unbounded session)
			h.logger.Printf("[SDP]   t=%s  (timing: 0 0 means session has no fixed start/end)", value)

		case 'm':
			// m=audio 9 UDP/TLS/RTP/SAVP 111 0
			// Media description — THE most important line:
			//   media-type port transport format-list
			//
			//   "audio" = we want an audio stream
			//   "9"     = port 9 is a dummy (WebRTC uses ICE for actual ports)
			//   "UDP/TLS/RTP/SAVP" = transport stack:
			//       UDP          — network layer
			//       TLS (DTLS)   — encryption layer (Datagram TLS)
			//       RTP          — real-time transport protocol
			//       SAVP         — secure audio/video profile
			//   "111 0" = payload type numbers (codecs we support)
			h.logger.Printf("[SDP]   m=%s  (media line — type, port, transport, codec IDs)", value)

			parts := strings.Fields(value)
			if len(parts) >= 3 {
				h.logger.Printf("[SDP]     ↳ media type: %s", parts[0])
				h.logger.Printf("[SDP]     ↳ port: %s (dummy for WebRTC — ICE determines real port)", parts[1])
				h.logger.Printf("[SDP]     ↳ transport: %s", parts[2])
				if len(parts) > 3 {
					h.logger.Printf("[SDP]     ↳ codec payload types: %s", strings.Join(parts[3:], ", "))
				}
			}

		case 'a':
			// Attributes — the bulk of WebRTC SDP. Many sub-types:
			switch {
			case strings.HasPrefix(value, "rtpmap:"):
				// a=rtpmap:111 opus/48000/2
				// Maps payload type number to codec name/rate/channels
				//   111        = the number from the m= line
				//   opus       = codec name (Opus is the standard WebRTC audio codec)
				//   48000      = clock rate in Hz (48kHz)
				//   2          = number of channels (stereo, but Opus sends mono by default)
				h.logger.Printf("[SDP]   a=%s  (codec mapping: payload-type → name/rate/channels)", value)

				if parts := strings.SplitN(value[7:], " ", 2); len(parts) == 2 {
					codecParts := strings.Split(parts[1], "/")
					h.logger.Printf("[SDP]     ↳ payload type %s = %s", parts[0], parts[1])
					if len(codecParts) >= 1 {
						h.logger.Printf("[SDP]     ↳ codec: %s", codecParts[0])
					}
					if len(codecParts) >= 2 {
						h.logger.Printf("[SDP]     ↳ clock rate: %s Hz", codecParts[1])
					}
					if len(codecParts) >= 3 {
						h.logger.Printf("[SDP]     ↳ channels: %s", codecParts[2])
					}
				}

			case strings.HasPrefix(value, "fmtp:"):
				// a=fmtp:111 minptime=10;useinbandfec=1
				// Format parameters — codec-specific settings
				//   minptime=10     → minimum packet time in ms
				//   useinbandfec=1  → enable Forward Error Correction
				//     FEC adds redundancy so audio can be recovered even if
				//     some packets are lost (critical for UDP-based audio)
				h.logger.Printf("[SDP]   a=%s  (format parameters — codec-specific settings)", value)

			case strings.HasPrefix(value, "ice-ufrag:"):
				// a=ice-ufrag:abc123
				// ICE username fragment — used in STUN Binding Requests to
				// authenticate ICE connectivity checks. Both sides exchange
				// their ice-ufrag via SDP, then include them in STUN packets
				// so the peer can verify "yes, this STUN packet is from the
				// person I'm trying to connect to, not a random attacker."
				h.logger.Printf("[SDP]   a=%s  (ICE credentials — username fragment for STUN auth)", value)

			case strings.HasPrefix(value, "ice-pwd:"):
				// a=ice-pwd:secretpassword
				// ICE password — paired with ice-ufrag to authenticate STUN.
				// The STUN message integrity is HMAC-SHA1(ice-pwd) — the peer
				// can verify the packet wasn't tampered with.
				h.logger.Printf("[SDP]   a=%s  (ICE credentials — password for STUN HMAC)", value)

			case strings.HasPrefix(value, "fingerprint:"):
				// a=fingerprint:sha-256 AA:BB:CC:DD:...
				// DTLS certificate fingerprint — the hash of the peer's
				// self-signed certificate. When the DTLS handshake happens
				// (directly between browsers over UDP), each side verifies
				// that the peer's certificate matches this fingerprint.
				//
				// This is how WebRTC authenticates without a CA:
				// 1. SDP carries the fingerprint (via trusted signaling channel)
				// 2. DTLS handshake sends the actual certificate
				// 3. Browser computes hash of received cert
				// 4. If hash matches fingerprint from SDP → trusted
				//
				// Think of it like SSH: "The fingerprint of the host key is
				// SHA256:xxx. Are you sure you want to continue?"
				h.logger.Printf("[SDP]   a=%s  (DTLS cert fingerprint — peer identity verification)", value)

			case strings.HasPrefix(value, "candidate:"):
				// a=candidate:1 1 UDP 2122 192.168.1.5 54321 typ host
				// ICE candidate — a network address where this peer can be reached.
				//
				// Fields: foundation component transport priority address port type
				//
				// Types:
				//   host  = local network interface (e.g., 192.168.1.5)
				//   srflx = server-reflexive (public IP discovered via STUN)
				//   relay = TURN relay (last resort, goes through a relay server)
				//
				// ICE tries candidates in priority order:
				//   host (fastest, LAN only) → srflx (works across NATs) → relay (always works)
				parts := strings.Fields(value)
				h.logger.Printf("[SDP]   a=candidate:%s  (ICE candidate — network address)", value[:min(len(value), 60)])
				if len(parts) >= 8 {
					h.logger.Printf("[SDP]     ↳ transport: %s, address: %s:%s, type: %s",
						parts[2], parts[4], parts[5], parts[7])
				}

			case strings.HasPrefix(value, "setup:"):
				// a=setup:actpass / active / passive
				// DTLS role: who initiates the DTLS handshake?
				//   actpass = I can be either client or server (used in offers)
				//   active  = I'll initiate the DTLS handshake (used in answers)
				//   passive = I'll wait for you to initiate
				h.logger.Printf("[SDP]   a=%s  (DTLS role — who initiates encryption handshake)", value)

			case strings.HasPrefix(value, "mid:"):
				// a=mid:0
				// Media ID — identifies this media section for BUNDLE grouping
				h.logger.Printf("[SDP]   a=%s  (media ID for BUNDLE)", value)

			case strings.HasPrefix(value, "rtcp-mux"):
				// a=rtcp-mux
				// Multiplex RTP and RTCP on the same port (saves a port pair)
				h.logger.Printf("[SDP]   a=%s  (RTP + RTCP on same port)", value)

			case strings.HasPrefix(value, "sendrecv"):
				// a=sendrecv — we want to both send AND receive audio
				// Other options: sendonly, recvonly, inactive
				h.logger.Printf("[SDP]   a=%s  (direction: we send AND receive audio)", value)

			case strings.HasPrefix(value, "group:BUNDLE"):
				// a=group:BUNDLE 0
				// Multiplexes all media streams over a single transport
				h.logger.Printf("[SDP]   a=%s  (all media over single transport)", value)

			case strings.HasPrefix(value, "extmap:"):
				// RTP header extension mapping — skip for clarity
			case strings.HasPrefix(value, "ssrc:"):
				// Synchronization source — identifies the audio stream
				h.logger.Printf("[SDP]   a=%s  (stream source identifier)", value)

			default:
				// Log other attributes without explanation
				if len(value) > 80 {
					h.logger.Printf("[SDP]   a=%s...  (attribute)", value[:80])
				} else {
					h.logger.Printf("[SDP]   a=%s  (attribute)", value)
				}
			}

		case 'c':
			// c=IN IP4 0.0.0.0
			// Connection data — dummy in WebRTC (ICE determines actual address)
			h.logger.Printf("[SDP]   c=%s  (connection address — dummy for WebRTC)", value)

		default:
			h.logger.Printf("[SDP]   %c=%s", lineType, value)
		}
	}

	h.logger.Printf("[SDP] ──── end %s ────", label)
}
