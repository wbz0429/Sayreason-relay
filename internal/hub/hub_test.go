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

func TestHostAnnounceProtocolVersionAndCapabilities(t *testing.T) {
	signer, _ := auth.NewSigner(auth.SignerOptions{})
	h := New(Options{
		Signer: signer,
		Broker: broker.NewMemoryBroker("node-rpcv1"),
	})
	defer h.Close()

	ctx := context.Background()
	hConn, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", OrgID: "org1", UserID: "u1", HostID: "host_rpc_01", PeerID: "host"})
	_, _, _ = hConn.ReadMessage() // relay/ready
	mConn, _ := dialTestPeer(t, h, PeerIdentity{Role: "mobile", OrgID: "org1", UserID: "u1", HostID: "host_rpc_01", PeerID: "m_rpc_1"})
	_, _, _ = mConn.ReadMessage() // relay/host_ready
	_, _, _ = hConn.ReadMessage() // relay/peer_joined

	// Announce valid protocolVersion + >32 capabilities + invalid keys + false boolean value
	caps := map[string]bool{"bad key": true, "a0_false": false, "pa": true, "explicitDirectory": true}
	for i := 0; i < 40; i++ {
		caps["k"+string(rune('a'+(i/26)))+string(rune('a'+(i%26)))] = i%2 == 0
	}
	announce, _ := json.Marshal(map[string]any{
		"type":            "relay/announce",
		"protocolVersion": 1,
		"capabilities":    caps,
		"hostName":        "RPC v1 Mac",
	})
	if err := hConn.WriteMessage(websocket.TextMessage, announce); err != nil {
		t.Fatalf("write announce: %v", err)
	}

	_ = mConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, updatedRaw, err := mConn.ReadMessage()
	if err != nil {
		t.Fatalf("read relay/host_updated: %v", err)
	}
	var updated struct {
		Type string          `json:"type"`
		Host broker.HostMeta `json:"host"`
	}
	if err := json.Unmarshal(updatedRaw, &updated); err != nil {
		t.Fatalf("unmarshal host_updated: %v", err)
	}
	if updated.Type != "relay/host_updated" || updated.Host.ProtocolVersion != 1 {
		t.Fatalf("expected relay/host_updated with protocolVersion=1, got %+v", updated)
	}
	if len(updated.Host.Capabilities) != 32 {
		t.Fatalf("expected capabilities deterministically capped at 32, got %d", len(updated.Host.Capabilities))
	}
	if val, present := updated.Host.Capabilities["a0_false"]; !present || val {
		t.Fatalf("expected false capability value preserved in JSON, got present=%v val=%v", present, val)
	}
	if _, leaked := updated.Host.Capabilities["bad key"]; leaked {
		t.Fatalf("expected invalid capability key filtered out")
	}

	// Invalid protocolVersion, invalid-only capabilities, non-bool capabilities, null, and oversized capabilities MUST NOT clobber existing state
	oversized := make(map[string]bool, 600)
	for i := 0; i < 600; i++ {
		oversized["cap_key_padding_0123456789_"+string(rune('a'+(i/26)%26))+string(rune('a'+i%26))+string(rune('0'+i%10))] = true
	}
	for _, badPayload := range []map[string]any{
		{"type": "relay/announce", "protocolVersion": 99999, "capabilities": map[string]bool{"bad key": true}},
		{"type": "relay/announce", "capabilities": map[string]string{"pa": "yes"}},
		{"type": "relay/announce", "capabilities": nil},
		{"type": "relay/announce", "capabilities": oversized},
	} {
		raw, _ := json.Marshal(badPayload)
		if err := hConn.WriteMessage(websocket.TextMessage, raw); err != nil {
			t.Fatalf("write bad announce: %v", err)
		}
		_ = mConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := mConn.ReadMessage(); err != nil {
			t.Fatalf("read after bad announce: %v", err)
		}
	}

	status := h.StatusForScope(ctx, "org1", "u1")
	if len(status.Hosts) != 1 || status.Hosts[0].ProtocolVersion != 1 || len(status.Hosts[0].Capabilities) != 32 {
		t.Fatalf("expected protocolVersion=1 and 32 capabilities preserved after invalid announces, got %+v", status.Hosts)
	}

	// Clone deep-copies Capabilities without aliasing (both populated and empty non-nil maps)
	cloned := status.Hosts[0].Clone()
	cloned.Capabilities["mutated"] = true
	if status.Hosts[0].Capabilities["mutated"] {
		t.Fatal("HostMeta.Clone() aliased populated Capabilities map")
	}
	emptyOrig := broker.HostMeta{HostID: "h_empty", Capabilities: map[string]bool{}}
	emptyClone := emptyOrig.Clone()
	if emptyClone.Capabilities != nil {
		t.Fatalf("expected Clone() to normalize empty map to nil, got %#v", emptyClone.Capabilities)
	}

	// Legacy host omitting protocolVersion and capabilities omits both JSON keys cleanly
	legacyHost, _ := dialTestPeer(t, h, PeerIdentity{Role: "host", OrgID: "org1", UserID: "u_legacy", HostID: "host_legacy_01", PeerID: "host"})
	_, _, _ = legacyHost.ReadMessage()
	legacyAnnounce, _ := json.Marshal(map[string]any{"type": "relay/announce", "hostName": "Legacy Mac"})
	if err := legacyHost.WriteMessage(websocket.TextMessage, legacyAnnounce); err != nil {
		t.Fatalf("write legacy announce: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	legacyStatus := h.StatusForScope(ctx, "org1", "u_legacy")
	legacyJSON, _ := json.Marshal(legacyStatus.Hosts[0])
	if strings.Contains(string(legacyJSON), "protocolVersion") || strings.Contains(string(legacyJSON), "capabilities") {
		t.Fatalf("expected legacy host JSON to omit protocolVersion/capabilities, got %s", string(legacyJSON))
	}
}

func TestHubBrokerProductRevocationAndMobileCloseCodeOrder(t *testing.T) {
	revocations := auth.NewRevocationStore(time.Hour, nil)
	brk := broker.NewMemoryBroker("node-1")
	h := New(Options{
		Revocations: revocations,
		Broker:      brk,
	})
	defer h.Close()

	// Host (pv=1, rcv=1) + Mobile (pv=1, rcv=1) + PA-only Host (pv=1, NoRemoteControl=true) + re-granted Host (pv=3, rcv=3).
	hConn1, _ := dialTestPeer(t, h, PeerIdentity{
		Role: "host", OrgID: "org1", UserID: "u1", HostID: "host_brk_1", PeerID: "host",
		AuthGeneration: 1, ProductVersion: 1, RemoteControlVersion: 1,
	})
	_, _, _ = hConn1.ReadMessage() // relay/ready

	mConn1, _ := dialTestPeer(t, h, PeerIdentity{
		Role: "mobile", OrgID: "org1", UserID: "u1", HostID: "host_brk_1", PeerID: "m_brk_1",
		AuthGeneration: 1, ProductVersion: 1, RemoteControlVersion: 1,
	})
	_, _, _ = mConn1.ReadMessage() // relay/host_ready
	_, _, _ = hConn1.ReadMessage() // relay/peer_joined

	hPAOnly, _ := dialTestPeer(t, h, PeerIdentity{
		Role: "host", OrgID: "org1", UserID: "u1", HostID: "host_brk_pa", PeerID: "host",
		AuthGeneration: 1, ProductVersion: 1, NoRemoteControl: true,
	})
	_, _, _ = hPAOnly.ReadMessage() // relay/ready

	hConn3, _ := dialTestPeer(t, h, PeerIdentity{
		Role: "host", OrgID: "org1", UserID: "u1", HostID: "host_brk_3", PeerID: "host",
		AuthGeneration: 1, ProductVersion: 3, RemoteControlVersion: 3,
	})
	_, _, _ = hConn3.ReadMessage() // relay/ready

	// 1. Cross-node remoteControl broker revocation (v=2) closes host_brk_1 & m_brk_1 with 4401 (mobile gets 4401, NOT 4001!),
	// while sparing host_brk_pa (NoRemoteControl) and host_brk_3 (rcv=3)!
	h.handleBrokerRevocation(broker.RevocationEvent{
		OrgID:                 "org1",
		UserID:                "u1",
		Product:               auth.ProductRemoteControl,
		RevokedProductVersion: 2,
		RevokedAtSec:          time.Now().Unix(),
	})

	_ = mConn1.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := mConn1.ReadMessage(); err == nil || !websocket.IsCloseError(err, CloseCodeRevoked) {
		t.Fatalf("expected mobile closed with 4401 (not 4001), got %v", err)
	}
	_ = hConn1.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := hConn1.ReadMessage(); err == nil || !websocket.IsCloseError(err, CloseCodeRevoked) {
		t.Fatalf("expected host_brk_1 closed with 4401, got %v", err)
	}
	// host_brk_pa and host_brk_3 stay alive!
	for name, conn := range map[string]*websocket.Conn{"paOnly": hPAOnly, "pv3": hConn3} {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay/ping","ts":1}`))
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, raw, err := conn.ReadMessage()
		if err != nil || !strings.Contains(string(raw), "relay/pong") {
			t.Fatalf("expected %s alive after remoteControl revocation, got raw=%q err=%v", name, string(raw), err)
		}
	}

	// 2. Cross-node personalAgent broker revocation (v=2) closes host_brk_pa (pv=1) with 4401, while sparing host_brk_3 (pv=3)!
	h.handleBrokerRevocation(broker.RevocationEvent{
		OrgID:                 "org1",
		UserID:                "u1",
		Product:               auth.ProductPersonalAgent,
		RevokedProductVersion: 2,
		RevokedAtSec:          time.Now().Unix(),
	})
	_ = hPAOnly.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := hPAOnly.ReadMessage(); err == nil || !websocket.IsCloseError(err, CloseCodeRevoked) {
		t.Fatalf("expected host_brk_pa closed with 4401, got %v", err)
	}
	_ = hConn3.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay/ping","ts":2}`))
	_ = hConn3.SetReadDeadline(time.Now().Add(time.Second))
	_, raw3, err3 := hConn3.ReadMessage()
	if err3 != nil || !strings.Contains(string(raw3), "relay/pong") {
		t.Fatalf("expected host_brk_3 alive after personalAgent v=2 revocation, got raw=%q err=%v", string(raw3), err3)
	}
}
