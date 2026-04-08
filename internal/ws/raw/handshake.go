package raw

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
)

// HTTPRequest represents a parsed HTTP/1.1 request.
// We parse this manually from raw TCP bytes instead of using net/http,
// because the goal is to understand what HTTP actually looks like on the wire.
//
// An HTTP/1.1 request looks like this:
//
//	GET /ws HTTP/1.1\r\n
//	Host: localhost:8080\r\n
//	Upgrade: websocket\r\n
//	Connection: Upgrade\r\n
//	Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n
//	\r\n
//
// The first line is the "request line" (method + path + version).
// Each subsequent line is a header (key: value) until we hit an empty line (\r\n\r\n).
type HTTPRequest struct {
	Method  string
	Path    string
	Headers map[string]string // stored with lowercase keys for case-insensitive lookup
}

// websocketGUID is the magic string defined in RFC 6455 §4.2.2.
// During the WebSocket handshake, the server concatenates the client's
// Sec-WebSocket-Key with this GUID, takes the SHA-1 hash, and base64-encodes
// the result. This proves to the client that the server understands the
// WebSocket protocol (and isn't just a random HTTP server that happens to
// return 101). The GUID is a fixed value — it never changes.
const websocketGUID = "258EAFA5-E914-47DA-95CA-5AB5DC16C427"

// ParseHTTPRequest reads an HTTP/1.1 request from a buffered reader.
//
// We use bufio.Reader.ReadString('\n') to read line by line. This works because
// HTTP/1.1 is a text protocol where each line ends with \r\n. The empty line
// (\r\n\r\n) marks the end of headers.
//
// We store headers with lowercase keys because HTTP headers are case-insensitive
// per RFC 7230 §3.2: "Each header field consists of a case-insensitive field name".
func ParseHTTPRequest(r *bufio.Reader) (*HTTPRequest, error) {
	// Read the request line: "GET /ws HTTP/1.1\r\n"
	requestLine, err := r.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("reading request line: %w", err)
	}
	requestLine = strings.TrimRight(requestLine, "\r\n")

	// Split into exactly 3 parts: method, path, version
	parts := strings.SplitN(requestLine, " ", 3)
	if len(parts) < 3 {
		return nil, fmt.Errorf("malformed request line: %q", requestLine)
	}

	req := &HTTPRequest{
		Method:  parts[0],
		Path:    parts[1],
		Headers: make(map[string]string),
	}

	// Read headers until we hit an empty line
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("reading header: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")

		// Empty line = end of headers
		if line == "" {
			break
		}

		// Split "Header-Name: value" at the first colon
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx < 0 {
			continue // skip malformed headers
		}
		key := strings.ToLower(strings.TrimSpace(line[:colonIdx]))
		value := strings.TrimSpace(line[colonIdx+1:])
		req.Headers[key] = value
	}

	return req, nil
}

// Upgrade reads an HTTP request from a raw TCP connection and performs the
// WebSocket upgrade handshake. This is the standalone entry point when no
// routing has been done yet.
func Upgrade(conn net.Conn) (*Conn, error) {
	reader := bufio.NewReader(conn)
	req, err := ParseHTTPRequest(reader)
	if err != nil {
		return nil, err
	}
	return UpgradeFromParsed(conn, reader, req)
}

// UpgradeFromParsed performs the WebSocket upgrade when the HTTP request has
// already been parsed by a router. This avoids double-parsing when the server
// needs to inspect the path before deciding to upgrade.
//
// The WebSocket handshake (RFC 6455 §4.2) works like this:
//
//  1. Client sends a normal HTTP GET request with special headers:
//     - Upgrade: websocket       (I want to switch protocols)
//     - Connection: Upgrade      (This connection should be upgraded)
//     - Sec-WebSocket-Key: <key> (Random 16-byte value, base64-encoded)
//
//  2. Server validates these headers, then responds with:
//     HTTP/1.1 101 Switching Protocols
//     Upgrade: websocket
//     Connection: Upgrade
//     Sec-WebSocket-Accept: <accept>
//
//  3. The accept value proves the server understands WebSocket:
//     accept = base64(SHA1(key + "258EAFA5-E914-47DA-95CA-5AB5DC16C427"))
//
// After the 101 response, the TCP connection is no longer HTTP — it's WebSocket.
// Both sides now communicate using WebSocket frames (see frame.go).
func UpgradeFromParsed(conn net.Conn, r *bufio.Reader, req *HTTPRequest) (*Conn, error) {
	// Validate that this is actually a WebSocket upgrade request
	if strings.ToLower(req.Headers["upgrade"]) != "websocket" {
		return nil, fmt.Errorf("missing or invalid Upgrade header: %q", req.Headers["upgrade"])
	}

	// The Connection header must contain "Upgrade" (it can have other values too,
	// e.g., "keep-alive, Upgrade", so we check for containment, not equality)
	if !strings.Contains(strings.ToLower(req.Headers["connection"]), "upgrade") {
		return nil, fmt.Errorf("missing or invalid Connection header: %q", req.Headers["connection"])
	}

	// The Sec-WebSocket-Key is a base64-encoded 16-byte random value.
	// The client generates this fresh for each handshake. We use it to compute
	// the accept value that proves we understand the WebSocket protocol.
	key := req.Headers["sec-websocket-key"]
	if key == "" {
		return nil, fmt.Errorf("missing Sec-WebSocket-Key header")
	}

	// Compute the accept value:
	// 1. Concatenate the client's key with the magic GUID
	// 2. Take SHA-1 hash (20 bytes)
	// 3. Base64-encode the hash
	//
	// Example:
	//   Key:    "dGhlIHNhbXBsZSBub25jZQ=="
	//   Concat: "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-5AB5DC16C427"
	//   SHA1:   0xb3 0x7a 0x4f 0x2c 0xc0 0x62 0x4f 0x16 0x90 0xf6 ...
	//   Base64: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	h := sha1.New()
	h.Write([]byte(key + websocketGUID))
	acceptValue := base64.StdEncoding.EncodeToString(h.Sum(nil))

	// Write the 101 Switching Protocols response.
	// After this response, the connection speaks WebSocket, not HTTP.
	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptValue + "\r\n" +
		"\r\n"

	if _, err := conn.Write([]byte(response)); err != nil {
		return nil, fmt.Errorf("writing upgrade response: %w", err)
	}

	return NewConn(conn, r), nil
}
