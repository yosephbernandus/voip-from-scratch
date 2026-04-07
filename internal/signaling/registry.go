package signaling

import (
	"sync"
	"time"

	"voip-from-scratch/internal/ws"
)

// Registry is the user location service — it tracks which users are online
// and maps their usernames to WebSocket connections.
//
// SIP analogy: This is equivalent to a SIP Registrar's location database.
// In SIP, users send REGISTER requests to bind their permanent identity
// (Address of Record / AOR) to their current network location (Contact).
//
//	AOR (Address of Record) = permanent identity = username
//	Contact                 = current location   = WebSocket connection
//
// The AOR stays the same forever (like a phone number). The Contact changes
// whenever the user reconnects — from a different browser tab, different
// device, or different network. The Registrar's job is to maintain this
// mapping so that when someone wants to reach "yoseph", they can find
// which WebSocket connection to forward the message to.
//
// In a production SIP system, registrations have an expiry time (the
// "Expires" header). Clients must re-REGISTER periodically to stay
// reachable. We skip expiry for simplicity — users are registered as
// long as their WebSocket is connected.
type Registry struct {
	mu    sync.RWMutex
	users map[string]*Registration
}

// Registration represents a user's current location — their identity
// plus how to reach them right now.
type Registration struct {
	Username     string
	Conn         *ws.Conn
	RegisteredAt time.Time
	UserAgent    string // browser user-agent string (like SIP's User-Agent header)
}

// NewRegistry creates an empty user registry.
func NewRegistry() *Registry {
	return &Registry{
		users: make(map[string]*Registration),
	}
}

// Register stores a user's location and returns the list of other online users.
//
// This is the equivalent of processing a SIP REGISTER request:
//   - The client says "I'm yoseph, you can reach me at this WebSocket"
//   - We store the binding and respond with who else is online
//
// Returns the list of OTHER online users (not including the registering user),
// so the client can populate its contact list.
func (r *Registry) Register(username string, conn *ws.Conn, userAgent string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	// If the user is already registered (reconnecting), close the old connection
	if existing, ok := r.users[username]; ok && existing.Conn != nil {
		existing.Conn.Close()
	}

	r.users[username] = &Registration{
		Username:     username,
		Conn:         conn,
		RegisteredAt: time.Now(),
		UserAgent:    userAgent,
	}

	// Return other online users
	others := make([]string, 0, len(r.users)-1)
	for name := range r.users {
		if name != username {
			others = append(others, name)
		}
	}
	return others
}

// Unregister removes a user from the registry.
// Called when a WebSocket connection drops (the user went offline).
// In SIP terms, this is like a REGISTER with Expires: 0.
func (r *Registry) Unregister(username string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.users, username)
}

// Lookup finds a user's registration by username.
// Returns nil if the user is not registered (equivalent to SIP 404 Not Found).
//
// In SIP proxy terms: when an INVITE arrives for "sip:james@host", the proxy
// looks up james in the location database. If found, it forwards the INVITE
// to james's Contact address. If not found, it responds with 404.
func (r *Registry) Lookup(username string) *Registration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.users[username]
}

// OnlineUsers returns a list of all currently registered usernames.
func (r *Registry) OnlineUsers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	users := make([]string, 0, len(r.users))
	for name := range r.users {
		users = append(users, name)
	}
	return users
}

// Broadcast sends a message to all registered users except the sender.
// Used for presence notifications (user_online, user_offline).
//
// In SIP, presence is handled by the SUBSCRIBE/NOTIFY mechanism (RFC 3856),
// which is much more complex. Our broadcast is a simplified version:
// whenever someone joins or leaves, we tell everyone else immediately.
func (r *Registry) Broadcast(sender string, data []byte) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for name, reg := range r.users {
		if name != sender {
			// Best-effort delivery — if a write fails, the connection is
			// probably broken and will be cleaned up by the read loop.
			_ = reg.Conn.WriteText(data)
		}
	}
}
