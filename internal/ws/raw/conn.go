package raw

import (
	"bufio"
	"fmt"
	"net"
	"sync"
)

// Conn is the from-scratch WebSocket connection wrapper.
// This is the original hand-rolled implementation preserved for educational reference.
// The production server uses gorilla/websocket via internal/ws/conn.go instead.
type Conn struct {
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer
	mu     sync.Mutex
}

func NewConn(conn net.Conn, r *bufio.Reader) *Conn {
	return &Conn{
		conn:   conn,
		reader: r,
		writer: bufio.NewWriter(conn),
	}
}

func (c *Conn) ReadMessage() ([]byte, error) {
	for {
		frame, err := ReadFrame(c.reader)
		if err != nil {
			return nil, fmt.Errorf("reading frame: %w", err)
		}

		switch frame.Opcode {
		case OpcodeText, OpcodeBinary:
			return frame.Payload, nil
		case OpcodePing:
			if err := c.writeFrame(OpcodePong, frame.Payload); err != nil {
				return nil, fmt.Errorf("sending pong: %w", err)
			}
		case OpcodePong:
			// ignore
		case OpcodeClose:
			_ = c.writeFrame(OpcodeClose, nil)
			return nil, fmt.Errorf("received close frame")
		}
	}
}

func (c *Conn) WriteText(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := WriteFrame(c.writer, OpcodeText, data); err != nil {
		return err
	}
	return c.writer.Flush()
}

func (c *Conn) writeFrame(opcode byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := WriteFrame(c.writer, opcode, payload); err != nil {
		return err
	}
	return c.writer.Flush()
}

func (c *Conn) Close() error {
	_ = c.writeFrame(OpcodeClose, nil)
	return c.conn.Close()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}
