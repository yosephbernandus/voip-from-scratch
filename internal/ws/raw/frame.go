package raw

import (
	"encoding/binary"
	"fmt"
	"io"
)

// WebSocket opcodes as defined in RFC 6455 §5.2.
// These go in the low 4 bits of the first byte of every frame.
const (
	OpcodeText   byte = 0x1 // UTF-8 text data
	OpcodeBinary byte = 0x2 // arbitrary binary data
	OpcodeClose  byte = 0x8 // connection close
	OpcodePing   byte = 0x9 // heartbeat request
	OpcodePong   byte = 0xA // heartbeat response
)

// Frame represents a single WebSocket frame.
//
// WebSocket communication happens through "frames" — binary-encoded messages
// with a small header. This is very different from raw TCP, which is just a
// byte stream with no message boundaries.
//
// Wire format (RFC 6455 §5.2):
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-------+-+-------------+-------------------------------+
//	|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
//	|I|S|S|S|  (4)  |A|     (7)     |           (16/64)             |
//	|N|V|V|V|       |S|             |   (if payload len==126/127)   |
//	| |1|2|3|       |K|             |                               |
//	+-+-+-+-+-------+-+-------------+-------------------------------+
//
// Byte 0: [FIN:1 bit][RSV1-3:3 bits][Opcode:4 bits]
//   - FIN=1 means this is the final (or only) frame of a message
//   - RSV bits are reserved for extensions (always 0 for us)
//
// Byte 1: [MASK:1 bit][Payload Length:7 bits]
//   - MASK=1 means the payload is XOR-masked (required client→server)
//   - Length encoding is variable:
//     0-125:  actual length (fits in 7 bits)
//     126:    next 2 bytes are uint16 big-endian actual length
//     127:    next 8 bytes are uint64 big-endian actual length
type Frame struct {
	FIN     bool
	Opcode  byte
	Payload []byte
}

// ReadFrame reads a single WebSocket frame from the wire.
//
// Client-to-server frames are always masked (RFC 6455 §5.1). The mask is a
// 4-byte key, and each payload byte is XORed with maskKey[i % 4].
//
// Why masking exists: It prevents a class of attacks against HTTP proxy caches.
// Without masking, a malicious WebSocket client could craft payload bytes that
// look like valid HTTP responses. An intermediary proxy might cache these fake
// responses and serve them to other users. The XOR mask makes the wire bytes
// unpredictable, so proxies can't misinterpret them as HTTP.
//
// Worked example — "hello" with mask key [0x37, 0xfa, 0x21, 0x3d]:
//
//	'h' (0x68) XOR 0x37 = 0x5f
//	'e' (0x65) XOR 0xfa = 0x9f
//	'l' (0x6c) XOR 0x21 = 0x4d
//	'l' (0x6c) XOR 0x3d = 0x51
//	'o' (0x6f) XOR 0x37 = 0x58
//	Masked on wire: [0x5f, 0x9f, 0x4d, 0x51, 0x58]
//	After unmasking: "hello"
func ReadFrame(r io.Reader) (*Frame, error) {
	// Read the first 2 bytes — they contain FIN, opcode, MASK, and base length
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("reading frame header: %w", err)
	}

	// Byte 0: FIN (bit 7) and Opcode (bits 0-3)
	fin := header[0]&0x80 != 0  // 0b10000000 — top bit
	opcode := header[0] & 0x0F  // 0b00001111 — bottom 4 bits

	// Byte 1: MASK (bit 7) and payload length (bits 0-6)
	masked := header[1]&0x80 != 0 // 0b10000000 — top bit
	length := uint64(header[1] & 0x7F) // 0b01111111 — bottom 7 bits

	// Extended payload length encoding:
	// The 7-bit length field can represent 0-125 directly.
	// For larger payloads, it acts as a flag:
	//   126 → read next 2 bytes as uint16 (supports up to 65,535 bytes)
	//   127 → read next 8 bytes as uint64 (supports up to 2^63 bytes)
	//
	// This variable-length encoding is efficient: small messages (which are
	// common in signaling) have only 2 bytes of overhead, while large messages
	// are still supported.
	switch length {
	case 126:
		extended := make([]byte, 2)
		if _, err := io.ReadFull(r, extended); err != nil {
			return nil, fmt.Errorf("reading 16-bit length: %w", err)
		}
		length = uint64(binary.BigEndian.Uint16(extended))
	case 127:
		extended := make([]byte, 8)
		if _, err := io.ReadFull(r, extended); err != nil {
			return nil, fmt.Errorf("reading 64-bit length: %w", err)
		}
		length = binary.BigEndian.Uint64(extended)
	}

	// Read the 4-byte mask key (only present if MASK bit is set).
	// Client→server frames MUST be masked; server→client frames MUST NOT be.
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return nil, fmt.Errorf("reading mask key: %w", err)
		}
	}

	// Read the payload
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("reading payload: %w", err)
		}
	}

	// Unmask the payload by XORing each byte with the corresponding mask byte.
	// The mask key repeats every 4 bytes: payload[i] ^= maskKey[i % 4]
	// XOR is its own inverse, so the same operation masks and unmasks.
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	return &Frame{
		FIN:     fin,
		Opcode:  opcode,
		Payload: payload,
	}, nil
}

// WriteFrame writes a WebSocket frame from server to client.
//
// Server-to-client frames are NOT masked (RFC 6455 §5.1). The masking
// requirement is asymmetric: only client→server traffic is masked because
// the attack it prevents (proxy cache poisoning) only works when a client
// sends crafted bytes through a proxy. Server→client traffic is trusted
// because the server controls what it sends.
func WriteFrame(w io.Writer, opcode byte, payload []byte) error {
	// Build the frame header
	// Byte 0: FIN=1 (we always send complete messages in one frame) + opcode
	header := []byte{0x80 | opcode}

	// Byte 1+: payload length encoding (no MASK bit — server frames are unmasked)
	length := len(payload)
	switch {
	case length <= 125:
		// Length fits in 7 bits — one byte
		header = append(header, byte(length))
	case length <= 65535:
		// Length needs 16 bits — marker byte 126 + 2 bytes
		header = append(header, 126)
		lenBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBytes, uint16(length))
		header = append(header, lenBytes...)
	default:
		// Length needs 64 bits — marker byte 127 + 8 bytes
		header = append(header, 127)
		lenBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(lenBytes, uint64(length))
		header = append(header, lenBytes...)
	}

	// Write header + payload. We write them separately rather than allocating
	// a combined buffer — the mutex in conn.go ensures atomicity at the frame level.
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("writing frame header: %w", err)
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return fmt.Errorf("writing frame payload: %w", err)
		}
	}
	return nil
}
