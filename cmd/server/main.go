package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"voip-from-scratch/internal/sip"
	"voip-from-scratch/internal/signaling"
	"voip-from-scratch/internal/ws"
)

// upgrader configures the WebSocket upgrade.
//
// CheckOrigin allows any origin — required for local development where
// the page origin (http://localhost:8080) differs from the WebSocket
// origin. In production, you'd validate the Origin header to prevent
// cross-site WebSocket hijacking (CSWSH).
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags)

	// Create the signaling infrastructure
	registry := signaling.NewRegistry()
	handler := signaling.NewHandler(registry, logger)

	// Set up HTTP routes
	mux := http.NewServeMux()

	// Serve the web client
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" || path == "/index.html" {
			http.ServeFile(w, r, "web/index.html")
			return
		}
		if path == "/wstest" {
			http.ServeFile(w, r, "web/wstest.html")
			return
		}
		http.NotFound(w, r)
	})

	// WebSocket endpoint — the core of our signaling server
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		// ── Log the raw HTTP upgrade request ──
		// This is what the browser sends BEFORE it becomes a WebSocket:
		//   GET /ws HTTP/1.1
		//   Host: localhost:8443
		//   Upgrade: websocket
		//   Connection: Upgrade
		//   Sec-WebSocket-Key: <random base64>
		//   Sec-WebSocket-Version: 13
		logger.Printf("[WS] ──── Upgrade Request from %s ────", r.RemoteAddr)
		logger.Printf("[WS]   %s %s %s", r.Method, r.URL.Path, r.Proto)
		logger.Printf("[WS]   Host: %s", r.Host)
		logger.Printf("[WS]   Upgrade: %s", r.Header.Get("Upgrade"))
		logger.Printf("[WS]   Connection: %s", r.Header.Get("Connection"))
		logger.Printf("[WS]   Sec-WebSocket-Key: %s", r.Header.Get("Sec-WebSocket-Key"))
		logger.Printf("[WS]   Sec-WebSocket-Version: %s", r.Header.Get("Sec-WebSocket-Version"))
		logger.Printf("[WS]   Origin: %s", r.Header.Get("Origin"))
		logger.Printf("[WS]   User-Agent: %s", r.Header.Get("User-Agent"))

		gorillaConn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			logger.Printf("[WS] Upgrade FAILED from %s: %v", r.RemoteAddr, err)
			return
		}

		// ── Log the successful upgrade ──
		// After Upgrade(), the server has already sent back:
		//   HTTP/1.1 101 Switching Protocols
		//   Upgrade: websocket
		//   Connection: Upgrade
		//   Sec-WebSocket-Accept: <SHA-1 hash of key + magic GUID>
		//
		// From this point on, the TCP connection speaks WebSocket frames, not HTTP.
		logger.Printf("[WS] ──── Upgrade Response (101 Switching Protocols) ────")
		logger.Printf("[WS]   Protocol upgraded for %s", r.RemoteAddr)
		logger.Printf("[WS]   Subprotocol: %q", gorillaConn.Subprotocol())
		logger.Printf("[WS]   Local addr:  %s", gorillaConn.LocalAddr())
		logger.Printf("[WS]   Remote addr: %s", gorillaConn.RemoteAddr())

		wsConn := ws.NewConn(gorillaConn)
		handler.HandleConnection(wsConn)
		logger.Printf("[WS] Disconnected %s", r.RemoteAddr)
	})

	// Load TLS certificate
	tlsConfig, err := loadTLS(logger)
	if err != nil {
		logger.Fatalf("Failed to load TLS: %v", err)
	}

	// Start HTTPS/WSS listener (primary — browsers need TLS for WebSocket)
	go startHTTPS(logger, mux, tlsConfig)

	// Start plain HTTP listener (fallback for non-browser clients)
	go startHTTP(logger, mux)

	// Start the UDP listener for SIP
	go startSIP(logger)

	logger.Println("=== voip-from-scratch server ===")
	logger.Println("HTTPS/WSS:  https://localhost:8443  (primary — use this in browser)")
	logger.Println("HTTP/WS:    http://localhost:8080   (fallback)")
	logger.Println("SIP/UDP:    udp://localhost:5060")
	logger.Println("")
	logger.Println("Open two browser tabs:")
	logger.Println("  Tab 1: https://localhost:8443?user=yoseph")
	logger.Println("  Tab 2: https://localhost:8443?user=james")

	// Block forever (the real work happens in goroutines)
	select {}
}

// startHTTPS runs the HTTPS/WSS server on port 8443.
func startHTTPS(logger *log.Logger, handler http.Handler, tlsConfig *tls.Config) {
	server := &http.Server{
		Addr:      ":8443",
		Handler:   handler,
		TLSConfig: tlsConfig,
	}
	logger.Println("[HTTPS] Listening on :8443")
	if err := server.ListenAndServeTLS("", ""); err != nil {
		logger.Fatalf("HTTPS server failed: %v", err)
	}
}

// startHTTP runs the plain HTTP/WebSocket server on port 8080.
func startHTTP(logger *log.Logger, handler http.Handler) {
	server := &http.Server{
		Addr:    ":8080",
		Handler: handler,
	}
	logger.Println("[HTTP] Listening on :8080")
	if err := server.ListenAndServe(); err != nil {
		logger.Fatalf("HTTP server failed: %v", err)
	}
}

// loadTLS loads TLS configuration, preferring mkcert-generated certs on disk.
//
// mkcert creates certificates signed by a local CA that it installs in the
// system trust store. This means browsers treat the cert like a real CA-signed
// cert — no security warnings, no WebSocket connection rejections.
//
// If certs/localhost.pem doesn't exist, falls back to a self-signed cert
// generated in memory (works for Go/curl clients but browsers may reject it).
func loadTLS(logger *log.Logger) (*tls.Config, error) {
	certFile := "certs/localhost.pem"
	keyFile := "certs/localhost-key.pem"

	// Try loading mkcert-generated certs from disk
	if _, err := os.Stat(certFile); err == nil {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading mkcert certs: %w", err)
		}
		logger.Println("[TLS] Loaded mkcert certificate from certs/")
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		}, nil
	}

	// Fall back to self-signed certificate
	logger.Println("[TLS] No mkcert certs found in certs/, generating self-signed")
	logger.Println("[TLS] Hint: run 'nix develop' then 'process-compose up' for browser-trusted certs")
	return generateSelfSignedTLS(logger)
}

// generateSelfSignedTLS creates an in-memory self-signed TLS certificate
// for localhost. This uses only Go stdlib (crypto/ecdsa, crypto/x509, etc.)
// — no external tools like openssl or mkcert needed.
//
// The certificate is:
//   - Valid for: localhost, 127.0.0.1, ::1
//   - Algorithm: ECDSA P-256 (fast, small keys)
//   - Validity: 1 year
//   - Generated fresh each server start (not persisted to disk)
//
// Browsers may reject WebSocket connections with self-signed certs even after
// accepting the cert for page loads. Use mkcert (via `nix develop`) for
// browser-trusted certs.
func generateSelfSignedTLS(logger *log.Logger) (*tls.Config, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}

	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := x509.Certificate{
		SerialNumber: serialNumber,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, fmt.Errorf("creating certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("loading key pair: %w", err)
	}

	logger.Println("[TLS] Generated self-signed certificate for localhost")

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// startSIP runs the SIP/UDP server.
func startSIP(logger *log.Logger) {
	transport, err := sip.NewTransport(":5060", logger)
	if err != nil {
		logger.Printf("[SIP] Cannot bind :5060 (%v), trying :5061", err)
		transport, err = sip.NewTransport(":5061", logger)
		if err != nil {
			logger.Printf("[SIP] Cannot bind :5061 either (%v) — SIP disabled", err)
			logger.Println("[SIP] WebSocket signaling still works without SIP")
			return
		}
		logger.Println("[SIP] Listening on :5061 (fallback)")
	} else {
		logger.Println("[SIP] Listening on :5060")
	}
	defer transport.Close()

	for {
		msg, addr, err := transport.Receive()
		if err != nil {
			continue
		}

		// ── Log the raw SIP request with all headers ──
		logger.Printf("[SIP] ──── Received from %s ────", addr)
		if msg.IsRequest {
			logger.Printf("[SIP]   Request: %s %s SIP/2.0", msg.Method, msg.RequestURI)
		} else {
			logger.Printf("[SIP]   Response: SIP/2.0 %d %s", msg.StatusCode, msg.ReasonPhrase)
		}
		for key, value := range msg.Headers {
			logger.Printf("[SIP]   %s: %s", key, value)
		}
		if msg.Body != "" {
			logger.Printf("[SIP]   Body (%d bytes): %s", len(msg.Body), msg.Body[:min(len(msg.Body), 200)])
		}

		var resp *sip.Message
		switch strings.ToUpper(msg.Method) {
		case sip.MethodRegister:
			resp = sip.NewResponse(msg, 200, "OK")
			resp.Headers["Contact"] = msg.Headers["Contact"]
		case sip.MethodOptions:
			resp = sip.NewResponse(msg, 200, "OK")
			resp.Headers["Allow"] = "REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS"
		case sip.MethodInvite:
			resp = sip.NewResponse(msg, 100, "Trying")
		case sip.MethodBye:
			resp = sip.NewResponse(msg, 200, "OK")
		case sip.MethodAck:
			continue
		case sip.MethodCancel:
			resp = sip.NewResponse(msg, 200, "OK")
		default:
			resp = sip.NewResponse(msg, 405, "Method Not Allowed")
			resp.Headers["Allow"] = "REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS"
		}

		if resp != nil {
			// ── Log the SIP response we're sending ──
			logger.Printf("[SIP] ──── Sending to %s ────", addr)
			logger.Printf("[SIP]   Response: SIP/2.0 %d %s", resp.StatusCode, resp.ReasonPhrase)
			for key, value := range resp.Headers {
				logger.Printf("[SIP]   %s: %s", key, value)
			}

			if err := transport.Send(resp, addr); err != nil {
				logger.Printf("[SIP] Send error to %s: %v", addr, err)
			}
		}
	}
}

func formatSIPSummary(msg *sip.Message) string {
	if msg.IsRequest {
		return fmt.Sprintf("%s %s", msg.Method, msg.RequestURI)
	}
	return fmt.Sprintf("%d %s", msg.StatusCode, msg.ReasonPhrase)
}
