package ws

import (
	"net"
	"sync"

	"github.com/gorilla/websocket"
)

// Conn wraps a gorilla WebSocket connection with a mutex-protected write API.
//
// gorilla/websocket supports one concurrent reader and one concurrent writer,
// but does NOT support multiple concurrent writers. Since our signaling server
// broadcasts to multiple users from different goroutines, we need a write mutex
// to prevent frame interleaving:
//
//	Goroutine 1 writes: [header1][payload1...]
//	Goroutine 2 writes:           [header2][payload2...]
//	Wire result:        [header1][header2][payload1...payload2...]  ← CORRUPT
//
// The mutex ensures each WriteText() call writes the complete frame atomically.
type Conn struct {
	conn *websocket.Conn
	mu   sync.Mutex // protects writes — frames must be atomic on the wire
}

// NewConn creates a WebSocket connection wrapper from a gorilla connection.
func NewConn(conn *websocket.Conn) *Conn {
	return &Conn{conn: conn}
}

// ReadMessage reads the next application-level message from the WebSocket.
//
// gorilla handles control frames (Ping/Pong/Close) internally:
// - Ping → automatically responds with Pong
// - Close → returns an error to signal the connection is done
//
// For data frames, it returns the payload to the caller.
func (c *Conn) ReadMessage() ([]byte, error) {
	_, data, err := c.conn.ReadMessage()
	return data, err
}

// WriteText sends a UTF-8 text message as a single WebSocket frame.
// This is mutex-protected to prevent frame interleaving when multiple
// goroutines broadcast to the same connection concurrently.
func (c *Conn) WriteText(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.WriteMessage(websocket.TextMessage, data)
}

// Close sends a WebSocket Close frame and closes the underlying TCP connection.
func (c *Conn) Close() error {
	return c.conn.Close()
}

// RemoteAddr returns the remote network address of the underlying TCP connection.
func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}
