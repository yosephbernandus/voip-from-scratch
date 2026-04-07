package signaling

import (
	"sync"
	"testing"
)

// mockConn creates a nil-safe Registration for testing.
// We can't create real ws.Conn without a TCP connection, so we test
// the registry's data structure logic independently.
func TestRegistryBasics(t *testing.T) {
	r := NewRegistry()

	// Register first user
	others := r.Register("alice", nil, "test-agent")
	if len(others) != 0 {
		t.Errorf("first register: got %d others, want 0", len(others))
	}

	// Register second user
	others = r.Register("bob", nil, "test-agent")
	if len(others) != 1 || others[0] != "alice" {
		t.Errorf("second register: got others=%v, want [alice]", others)
	}

	// Lookup
	if r.Lookup("alice") == nil {
		t.Error("lookup alice: got nil")
	}
	if r.Lookup("charlie") != nil {
		t.Error("lookup charlie: expected nil")
	}

	// OnlineUsers
	users := r.OnlineUsers()
	if len(users) != 2 {
		t.Errorf("online users: got %d, want 2", len(users))
	}

	// Unregister
	r.Unregister("alice")
	if r.Lookup("alice") != nil {
		t.Error("after unregister: alice should be nil")
	}
	users = r.OnlineUsers()
	if len(users) != 1 {
		t.Errorf("after unregister: got %d users, want 1", len(users))
	}
}

// TestRegistryConcurrency verifies thread safety by registering and
// unregistering from multiple goroutines simultaneously.
func TestRegistryConcurrency(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup

	// 100 goroutines registering concurrently
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			name := string(rune('a' + (n % 26)))
			r.Register(name, nil, "")
			r.Lookup(name)
			r.OnlineUsers()
		}(i)
	}

	wg.Wait()

	// Should not panic — the test passes if we get here without data races
	users := r.OnlineUsers()
	if len(users) == 0 {
		t.Error("expected some users after concurrent registration")
	}
}
