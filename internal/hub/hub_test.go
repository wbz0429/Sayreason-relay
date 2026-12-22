package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/auth"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/broker"
)

func dialTestPeer(t *testing.T, h *Hub, id PeerIdentity) (*websocket.Conn, *Peer) {
	t.Helper()
	var (
		mu       sync.Mutex
		attached *Peer
		ready    = make(chan struct{})
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		p := h.Attach(conn, id)
		mu.Lock()
		attached = p
		mu.Unlock()
		close(ready)
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	<-ready
	mu.Lock()
	defer mu.Unlock()
	return clientConn, attached
}

func TestHubCapsCrossAccountAndHostReplacement(t *testing.T) {
	signer, _ := auth.NewSigner(auth.SignerOptions{})
	h := New(Options{
		MaxHostsPerUser:   2,
		MaxMobilesPerHost: 2,
		MaxHostsGlobal:    3,
		Signer:            signer,
		Broker:            broker.NewMemoryBroker("node-test"),
	})
	defer h.Close()

	ctx := context.Background()

	// Connect 2 hosts for u1
	h1Conn, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", UserID: "u1", HostID: "host_u1_a", PeerID: "host"})
	_, msg, err := h1Conn.ReadMessage()
	if err != nil || !strings.Contains(string(msg), `"relay/ready"`) {
		t.Fatalf("expected relay/ready, got %q err=%v", string(msg), err)
	}
	h2Conn, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", UserID: "u1", HostID: "host_u1_b", PeerID: "host"})
	_, _, _ = h2Conn.ReadMessage()

	// 3rd distinct host for u1 must hit ASSISTANT_HOSTS_LIMIT (429)
	if _, upgErr := h.CanAcceptUpgrade(ctx, "host", "host_u1_c", "u1"); upgErr == nil || upgErr.Status != 429 || upgErr.Code != "ASSISTANT_HOSTS_LIMIT" {
		t.Fatalf("expected 429 ASSISTANT_HOSTS_LIMIT, got %+v", upgErr)
	}

	// Cross-account mobile trying to connect to u1's host gets 404 ASSISTANT_HOST_OFFLINE
	if _, upgErr := h.CanAcceptUpgrade(ctx, "mobile", "host_u1_a", "u2"); upgErr == nil || upgErr.Status != 404 || upgErr.Code != "ASSISTANT_HOST_OFFLINE" {
		t.Fatalf("expected cross-account 404 ASSISTANT_HOST_OFFLINE, got %+v", upgErr)
	}

	// Global host cap (3): u2 adds 1 host -> total 3 -> u3 gets 503 ASSISTANT_RELAY_CAPACITY
	h3Conn, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", UserID: "u2", HostID: "host_u2_a", PeerID: "host"})
	_, _, _ = h3Conn.ReadMessage()
	if _, upgErr := h.CanAcceptUpgrade(ctx, "host", "host_u3_a", "u3"); upgErr == nil || upgErr.Status != 503 || upgErr.Code != "ASSISTANT_RELAY_CAPACITY" {
		t.Fatalf("expected 503 ASSISTANT_RELAY_CAPACITY, got %+v", upgErr)
	}

	// Mobile cap per host (2)
	m1Conn, _ := dialTestPeer(t, h, PeerIdentity{Role: "mobile", UserID: "u1", HostID: "host_u1_a", PeerID: "m_1"})
	_, _, _ = m1Conn.ReadMessage() // host_ready
	_, _, _ = h1Conn.ReadMessage() // peer_joined

	m2Conn, _ := dialTestPeer(t, h, PeerIdentity{Role: "mobile", UserID: "u1", HostID: "host_u1_a", PeerID: "m_2"})
	_, _, _ = m2Conn.ReadMessage() // host_ready
	_, _, _ = h1Conn.ReadMessage() // peer_joined

	if _, upgErr := h.CanAcceptUpgrade(ctx, "mobile", "host_u1_a", "u1"); upgErr == nil || upgErr.Status != 429 || upgErr.Code != "ASSISTANT_RELAY_FULL" {
		t.Fatalf("expected 429 ASSISTANT_RELAY_FULL, got %+v", upgErr)
	}

	// Replacing same hostId cleanly closes old host with 4000 and old mobiles with 4001!
	h1NewConn, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", UserID: "u1", HostID: "host_u1_a", PeerID: "host"})
	_, readyMsg, err := h1NewConn.ReadMessage()
	if err != nil || !strings.Contains(string(readyMsg), `"relay/ready"`) {
		t.Fatalf("replacement host did not get relay/ready: %q err=%v", string(readyMsg), err)
	}

	_ = h1Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, oldHostErr := h1Conn.ReadMessage()
	if !websocket.IsCloseError(oldHostErr, CloseCodeHostReplaced) {
		t.Fatalf("expected old host close 4000, got %v", oldHostErr)
	}

	_ = m1Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, oldMobErr := m1Conn.ReadMessage()
	if !websocket.IsCloseError(oldMobErr, CloseCodeHostOffline) {
		t.Fatalf("expected old mobile close 4001, got %v", oldMobErr)
	}

	// Ensure old host's cleanup did NOT delete the replacement host!
	time.Sleep(50 * time.Millisecond)
	status := h.StatusForUser(ctx, "u1")
	if !status.Online || len(status.Hosts) != 2 {
		t.Fatalf("expected replacement host to remain online, status=%+v", status)
	}
}

func TestSlowConsumerBoundedQueueEviction(t *testing.T) {
	signer, _ := auth.NewSigner(auth.SignerOptions{})
	h := New(Options{
		Signer: signer,
		Broker: broker.NewMemoryBroker("node-slow"),
		PeerConfig: PeerConfig{
			MaxFrameBytes:  64 * 1024,
			MaxQueueFrames: 8,
			MaxQueueBytes:  16 * 1024,
			ReadTimeout:    10 * time.Second,
			WriteWait:      2 * time.Second,
			PingInterval:   30 * time.Second,
		},
	})
	defer h.Close()

	// Connect host & mobile; mobile will NOT read anything from its socket.
	_, slowPeer := dialTestPeer(t, h, PeerIdentity{Role: "host", UserID: "u_slow", HostID: "host_slow_01", PeerID: "host"})

	// Hammer Send() far beyond MaxQueueFrames / MaxQueueBytes — must never block and must evict slow consumer!
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = 'x'
	}
	frame, _ := json.Marshal(map[string]string{"pad": string(payload)})

	start := time.Now()
	evicted := false
	for i := 0; i < 200; i++ {
		if !slowPeer.Send(frame) {
			evicted = true
			break
		}
	}
	elapsed := time.Since(start)
	if !evicted {
		t.Fatal("expected slow consumer to be evicted when queue overflows")
	}
	if !slowPeer.Evicted() {
		t.Fatal("expected slowPeer.Evicted() == true")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Send blocked too long on slow consumer: %v", elapsed)
	}

	select {
	case <-slowPeer.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("evicted slow consumer writePump did not terminate")
	}
}
