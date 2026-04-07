package sip

import (
	"fmt"
	"log"
	"net"
)

// Transport handles sending and receiving SIP messages over UDP.
//
// SIP over UDP is fundamentally different from SIP over TCP:
//
//   - UDP gives us message boundaries for free. Each UDP datagram is a discrete
//     unit — when we call ReadFrom(), we get exactly one complete SIP message.
//     With TCP, we'd need to parse Content-Length and read exactly that many
//     bytes after the headers to know where one message ends and the next begins.
//
//   - UDP is connectionless. We don't maintain persistent connections to peers.
//     Each message is independently addressed and routed. This matches SIP's
//     design: SIP messages carry their own routing information (Via headers),
//     so they don't depend on the transport layer for routing.
//
//   - UDP can lose messages. SIP handles this at the application layer with
//     retransmission timers (Timer A/B for INVITE, Timer E/F for non-INVITE).
//     We don't implement retransmission in this educational project.
//
// Under the hood, net.ListenPacket("udp", addr) calls:
//
//	socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) → creates a UDP socket
//	bind(addr) → associates the socket with a local address and port
//
// After bind, the socket can both send and receive UDP datagrams on that port.
type Transport struct {
	conn   net.PacketConn
	logger *log.Logger
}

// NewTransport creates a UDP transport bound to the given address.
// addr should be in the form ":5060" (all interfaces) or "192.168.1.50:5060".
func NewTransport(addr string, logger *log.Logger) (*Transport, error) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("binding UDP %s: %w", addr, err)
	}
	return &Transport{conn: conn, logger: logger}, nil
}

// Receive blocks until a SIP message arrives on the UDP socket.
//
// We use a 65535-byte buffer because that's the maximum UDP payload size
// (UDP length field is 16 bits → max 65535 bytes including the 8-byte UDP
// header, so max payload is 65527 bytes). In practice, SIP messages over
// UDP should stay under ~1472 bytes (Ethernet MTU minus IP+UDP headers)
// to avoid IP fragmentation. Fragmented UDP is unreliable because if any
// fragment is lost, the entire datagram is dropped.
func (t *Transport) Receive() (*Message, *net.UDPAddr, error) {
	buf := make([]byte, 65535)
	n, addr, err := t.conn.ReadFrom(buf)
	if err != nil {
		return nil, nil, fmt.Errorf("reading UDP: %w", err)
	}

	msg, err := Parse(buf[:n])
	if err != nil {
		t.logger.Printf("SIP parse error from %s: %v", addr, err)
		return nil, nil, err
	}

	return msg, addr.(*net.UDPAddr), nil
}

// Send serializes a SIP message and sends it to the specified address.
//
// The kernel path for this operation:
//
//	Serialize message → []byte
//	WriteTo() → sendto() syscall
//	Kernel: add UDP header (src port, dst port, length, checksum)
//	Kernel: add IP header (src IP, dst IP, TTL, protocol=17/UDP)
//	Kernel: route to network interface → NIC → wire
//
// Because this is UDP, there's no connection setup (no TCP handshake),
// no acknowledgment, and no guarantee of delivery. The message either
// arrives or it doesn't. SIP's own retransmission logic handles reliability.
func (t *Transport) Send(msg *Message, addr *net.UDPAddr) error {
	data := msg.Serialize()
	_, err := t.conn.WriteTo(data, addr)
	if err != nil {
		return fmt.Errorf("sending SIP to %s: %w", addr, err)
	}
	return nil
}

// Close shuts down the UDP socket.
func (t *Transport) Close() error {
	return t.conn.Close()
}
