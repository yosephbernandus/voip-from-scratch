package signaling

import (
	"encoding/json"
	"fmt"
	"log"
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
