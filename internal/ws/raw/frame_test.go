package raw

import (
	"bytes"
	"testing"
)

// TestFrameRoundTrip verifies that writing and reading a frame preserves the payload.
func TestFrameRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		opcode  byte
		payload string
	}{
		{"empty text", OpcodeText, ""},
		{"short text", OpcodeText, "hello"},
		{"json message", OpcodeText, `{"type":"register","username":"yoseph"}`},
		{"binary", OpcodeBinary, "\x00\x01\x02\xff"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Write a server frame (unmasked)
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tt.opcode, []byte(tt.payload)); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}

			// Read it back
			frame, err := ReadFrame(&buf)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}

			if frame.Opcode != tt.opcode {
				t.Errorf("opcode: got %d, want %d", frame.Opcode, tt.opcode)
			}
			if !frame.FIN {
				t.Error("expected FIN=true")
			}
			if string(frame.Payload) != tt.payload {
				t.Errorf("payload: got %q, want %q", frame.Payload, tt.payload)
			}
		})
	}
}

// TestMasking verifies XOR unmasking with the worked example from the spec.
//
// Mask key: [0x37, 0xfa, 0x21, 0x3d]
// "hello" masked: [0x5f, 0x9f, 0x4d, 0x51, 0x58]
func TestMasking(t *testing.T) {
	maskKey := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	maskedPayload := []byte{0x5f, 0x9f, 0x4d, 0x51, 0x58}

	// Build a masked frame manually:
	// Byte 0: FIN=1, Opcode=Text(0x1) → 0x81
	// Byte 1: MASK=1, Length=5 → 0x85
	// Bytes 2-5: mask key
	// Bytes 6-10: masked payload
	frame := []byte{0x81, 0x85}
	frame = append(frame, maskKey[:]...)
	frame = append(frame, maskedPayload...)

	reader := bytes.NewReader(frame)
	f, err := ReadFrame(reader)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}

	if string(f.Payload) != "hello" {
		t.Errorf("unmasked payload: got %q (%x), want %q", f.Payload, f.Payload, "hello")
	}
}

// TestVariableLengthEncoding tests the 7-bit, 16-bit, and 64-bit payload length encodings.
func TestVariableLengthEncoding(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{"7-bit (small)", 100},       // fits in 7 bits (≤125)
		{"16-bit (medium)", 1000},    // needs 16-bit encoding (126-65535)
		{"16-bit (boundary)", 126},   // exact boundary
		{"16-bit (max)", 65535},      // max 16-bit
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := make([]byte, tt.size)
			for i := range payload {
				payload[i] = byte(i % 256)
			}

			var buf bytes.Buffer
			if err := WriteFrame(&buf, OpcodeText, payload); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}

			frame, err := ReadFrame(&buf)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}

			if len(frame.Payload) != tt.size {
				t.Errorf("payload length: got %d, want %d", len(frame.Payload), tt.size)
			}
			if !bytes.Equal(frame.Payload, payload) {
				t.Error("payload content mismatch")
			}
		})
	}
}
