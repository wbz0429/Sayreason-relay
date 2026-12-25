package broker

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRedisServer is a minimal pure-Go RESP2 server used to test RedisBroker without external services.
type fakeRedisServer struct {
	ln       net.Listener
	password string

	mu     sync.Mutex
	hashes map[string]map[string]string
	subs   map[string]map[*fakeRedisClient]struct{}
	conns  map[net.Conn]struct{}
}

type fakeRedisClient struct {
	conn net.Conn
	w    *bufio.Writer
	mu   sync.Mutex
}

func (c *fakeRedisClient) writeRaw(s string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.w.WriteString(s); err != nil {
		return err
	}
	return c.w.Flush()
}

func startFakeRedis(t *testing.T, password string) *fakeRedisServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeRedisServer{
		ln:       ln,
		password: password,
		hashes:   make(map[string]map[string]string),
		subs:     make(map[string]map[*fakeRedisClient]struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
	go s.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	return s
}

func (s *fakeRedisServer) addr() string {
	return s.ln.Addr().String()
}

func (s *fakeRedisServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

func (s *fakeRedisServer) handleConn(conn net.Conn) {
	rd := bufio.NewReader(conn)
	client := &fakeRedisClient{conn: conn, w: bufio.NewWriter(conn)}
	authed := s.password == ""
	var subscribed []string

	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		for _, ch := range subscribed {
			if m := s.subs[ch]; m != nil {
				delete(m, client)
			}
		}
		s.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		val, err := readRESPValue(rd)
		if err != nil {
			return
		}
		arr, ok := val.([]any)
		if !ok || len(arr) == 0 {
			continue
		}
		args := make([]string, len(arr))
		for i, item := range arr {
			args[i], _ = item.(string)
		}
		cmd := strings.ToUpper(args[0])

		if cmd == "AUTH" {
			pass := args[len(args)-1]
			if pass == s.password {
				authed = true
				_ = client.writeRaw("+OK\r\n")
			} else {
				_ = client.writeRaw("-ERR invalid password\r\n")
			}
			continue
		}
		if !authed {
			_ = client.writeRaw("-NOAUTH Authentication required\r\n")
			continue
		}

		switch cmd {
		case "PING":
			_ = client.writeRaw("+PONG\r\n")
		case "SELECT":
			_ = client.writeRaw("+OK\r\n")
		case "EXPIRE":
			_ = client.writeRaw(":1\r\n")
		case "HSET":
			if len(args) >= 4 {
				s.mu.Lock()
				if s.hashes[args[1]] == nil {
					s.hashes[args[1]] = make(map[string]string)
				}
				s.hashes[args[1]][args[2]] = args[3]
				s.mu.Unlock()
			}
			_ = client.writeRaw(":1\r\n")
		case "HGET":
			s.mu.Lock()
			v, exists := s.hashes[args[1]][args[2]]
			s.mu.Unlock()
			if !exists {
				_ = client.writeRaw("$-1\r\n")
			} else {
				_ = client.writeRaw(fmt.Sprintf("$%d\r\n%s\r\n", len(v), v))
			}
		case "HGETALL":
			s.mu.Lock()
			m := s.hashes[args[1]]
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(m)*2)
			for k, v := range m {
				fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(k), k, len(v), v)
			}
			s.mu.Unlock()
			_ = client.writeRaw(b.String())
		case "HDEL":
			s.mu.Lock()
			if m := s.hashes[args[1]]; m != nil {
				delete(m, args[2])
			}
			s.mu.Unlock()
			_ = client.writeRaw(":1\r\n")
		case "SUBSCRIBE":
			s.mu.Lock()
			for i, ch := range args[1:] {
				if s.subs[ch] == nil {
					s.subs[ch] = make(map[*fakeRedisClient]struct{})
				}
				s.subs[ch][client] = struct{}{}
				subscribed = append(subscribed, ch)
				msg := fmt.Sprintf("*3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:%d\r\n", len(ch), ch, i+1)
				_ = client.writeRaw(msg)
			}
			s.mu.Unlock()
		case "PUBLISH":
			ch, payload := args[1], args[2]
			s.mu.Lock()
			targets := make([]*fakeRedisClient, 0, len(s.subs[ch]))
			for c := range s.subs[ch] {
				targets = append(targets, c)
			}
			s.mu.Unlock()
			frame := fmt.Sprintf("*3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(ch), ch, len(payload), payload)
			for _, t := range targets {
				_ = t.writeRaw(frame)
			}
			_ = client.writeRaw(fmt.Sprintf(":%d\r\n", len(targets)))
		default:
			_ = client.writeRaw("-ERR unknown command\r\n")
		}
	}
}

func TestRedisBrokerCrossNodeRegistryAndPubSub(t *testing.T) {
	srv := startFakeRedis(t, "secretpass")
	redisURL := "redis://:secretpass@" + srv.addr() + "/1"

	b1, err := NewRedisBroker("node-1", redisURL)
	if err != nil {
		t.Fatalf("NewRedisBroker node-1 failed: %v", err)
	}
	defer b1.Close()

	b2, err := NewRedisBroker("node-2", redisURL)
	if err != nil {
		t.Fatalf("NewRedisBroker node-2 failed: %v", err)
	}
	defer b2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	node2Events := make(chan RelayEvent, 4)
	node2Revokes := make(chan RevocationEvent, 4)
	if err := b2.Subscribe(ctx, func(ev RelayEvent) { node2Events <- ev }, func(ev RevocationEvent) { node2Revokes <- ev }); err != nil {
		t.Fatalf("b2 Subscribe failed: %v", err)
	}
	if err := b1.Subscribe(ctx, nil, nil); err != nil {
		t.Fatalf("b1 Subscribe failed: %v", err)
	}

	// Host registered on node-1 must be discoverable on node-2 with ProtocolVersion + Capabilities (including false)
	if err := b1.RegisterHost(ctx, "user_9", HostMeta{
		HostID:          "eng_123456",
		HostName:        "Workstation",
		ProtocolVersion: 1,
		Capabilities:    map[string]bool{"pa": true, "explicitDirectory": true, "betaOnly": false},
		OwnsAssistant:   true,
	}); err != nil {
		t.Fatalf("RegisterHost failed: %v", err)
	}

	hosts, err := b2.ListHosts(ctx, "user_9")
	if err != nil || len(hosts) != 1 || hosts[0].NodeID != "node-1" || hosts[0].Meta.HostName != "Workstation" {
		t.Fatalf("unexpected ListHosts on node-2: %+v err=%v", hosts, err)
	}
	if hosts[0].Meta.ProtocolVersion != 1 || !hosts[0].Meta.Capabilities["pa"] {
		t.Fatalf("expected ProtocolVersion/Capabilities preserved in Redis ListHosts, got %+v", hosts[0].Meta)
	}
	if betaVal, ok := hosts[0].Meta.Capabilities["betaOnly"]; !ok || betaVal {
		t.Fatalf("expected false capability value preserved in Redis ListHosts, got ok=%v val=%v", ok, betaVal)
	}

	// Unicast cross-node frame from node-1 to node-2
	if err := b1.PublishToNode(ctx, "node-2", RelayEvent{
		Kind:    EventKindHostToMobile,
		UserID:  "user_9",
		HostID:  "eng_123456",
		PeerID:  "m_abc",
		Payload: `{"hello":"world"}`,
	}); err != nil {
		t.Fatalf("PublishToNode failed: %v", err)
	}
	select {
	case ev := <-node2Events:
		if ev.Kind != EventKindHostToMobile || ev.PeerID != "m_abc" || ev.Payload != `{"hello":"world"}` {
			t.Fatalf("unexpected cross-node event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cross-node RelayEvent")
	}

	// Revocation broadcast from node-1 reaches node-2 immediately
	minAG := 5
	if err := b1.PublishRevocation(ctx, RevocationEvent{
		UserID:            "user_9",
		MinAuthGeneration: &minAG,
		RevokedAtMs:       time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("PublishRevocation failed: %v", err)
	}
	select {
	case rev := <-node2Revokes:
		if rev.UserID != "user_9" || rev.MinAuthGeneration == nil || *rev.MinAuthGeneration != 5 {
			t.Fatalf("unexpected revocation event: %+v", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cross-node RevocationEvent")
	}

	// Multi-node single-product policy-changed revocation MUST preserve Product, RevokedProductVersion, MinProductVersion!
	minPV := 3
	if err := b1.PublishRevocation(ctx, RevocationEvent{
		OrgID:                 "org_alpha",
		UserID:                "user_9",
		Product:               "personalAgent",
		RevokedProductVersion: 2,
		MinProductVersion:     &minPV,
		RevokedAtSec:          1800000000,
		RevokedAtMs:           1800000000000,
	}); err != nil {
		t.Fatalf("PublishRevocation personalAgent failed: %v", err)
	}
	select {
	case rev := <-node2Revokes:
		if rev.OrgID != "org_alpha" || rev.UserID != "user_9" || rev.Product != "personalAgent" ||
			rev.RevokedProductVersion != 2 || rev.MinProductVersion == nil || *rev.MinProductVersion != 3 ||
			rev.MinAuthGeneration != nil {
			t.Fatalf("cross-node product revocation corrupted: %+v", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cross-node product RevocationEvent")
	}

	// Foreign product on sso:policy-changed or sso:logout MUST be ignored (never turned into account-wide logout!),
	// while remoteControl on sso:policy-changed IS delivered with Product="remoteControl" & MinProductVersion=5!
	if _, err := b1.do(ctx, "PUBLISH", redisSSOPolicyChangedChannel,
		`{"org_id":"org_alpha","sub":"user_9","product":"peerHub","product_version":2,"iat":1800000001}`); err != nil {
		t.Fatalf("PUBLISH foreign peerHub failed: %v", err)
	}
	if _, err := b1.do(ctx, "PUBLISH", redisSSOLogoutChannel,
		`{"org_id":"org_alpha","sub":"user_9","product":"knowledgeHub","product_version":2,"iat":1800000001}`); err != nil {
		t.Fatalf("PUBLISH foreign knowledgeHub on sso:logout failed: %v", err)
	}
	if _, err := b1.do(ctx, "PUBLISH", redisSSOPolicyChangedChannel,
		`{"org_id":"org_alpha","sub":"user_9","product":"remoteControl","product_version":4,"iat":1800000002}`); err != nil {
		t.Fatalf("PUBLISH remoteControl failed: %v", err)
	}
	select {
	case rev := <-node2Revokes:
		if rev.OrgID != "org_alpha" || rev.UserID != "user_9" || rev.Product != "remoteControl" ||
			rev.RevokedProductVersion != 4 || rev.MinProductVersion == nil || *rev.MinProductVersion != 5 {
			t.Fatalf("expected remoteControl event (and foreign products dropped), got %+v", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for remoteControl sso:policy-changed event")
	}

	// Unregister host on node-1 removes it from node-2's view
	if err := b1.UnregisterHost(ctx, "user_9", "eng_123456"); err != nil {
		t.Fatalf("UnregisterHost failed: %v", err)
	}
	if _, ok, _ := b2.GetHost(ctx, "user_9", "eng_123456"); ok {
		t.Fatal("expected host to be removed from Redis")
	}
}
