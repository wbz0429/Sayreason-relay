package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/auth"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/broker"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/config"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/hub"
	"github.com/Xingyuan-Shusuan/Sayreason-relay/internal/media"
)

type testEnv struct {
	srv         *Server
	httpSrv     *httptest.Server
	adminHits   *atomic.Int32
	adminFail   *atomic.Bool
	signer      *auth.Signer
	revocations *auth.RevocationStore
	hub         *hub.Hub
	now         func() time.Time
	advance     func(time.Duration)
}

func newTestEnv(t *testing.T, mutCfg func(*config.Config)) *testEnv {
	t.Helper()

	var adminHits atomic.Int32
	var adminFail atomic.Bool

	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminHits.Add(1)
		if adminFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"MAINTENANCE","message":"down"}}`))
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Token format in test mock: "admin:<userId>:<empId>:<orgId>:<name>[:<authGen>]"
		if !strings.HasPrefix(tok, "admin:") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"TOKEN_EXPIRED","message":"invalid admin token"}}`))
			return
		}
		parts := strings.Split(tok, ":")
		if len(parts) < 5 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ag := 1
		if len(parts) >= 6 {
			_, _ = fmt.Sscanf(parts[5], "%d", &ag)
		}
		caps := map[string]any{"assistantRelay": true}
		if parts[1] == "user_forbidden" {
			caps["assistantRelay"] = false
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":             parts[1],
			"employeeId":     parts[2],
			"orgId":          parts[3],
			"name":           parts[4],
			"authGeneration": ag,
			"capabilities":   caps,
		})
	}))
	t.Cleanup(adminSrv.Close)

	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceFn := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	cfg := config.Default()
	cfg.AdminBaseURL = adminSrv.URL
	cfg.AdminMaxQPS = 100
	cfg.AdminMaxBurst = 20
	cfg.AdminMaxConcurrency = 8
	cfg.AdminCBThreshold = 3
	cfg.AdminCBOpenDuration = 15 * time.Second
	cfg.InternalRevokeSecret = "test-internal-hmac-secret"
	cfg.DrainPreDelay = 50 * time.Millisecond
	cfg.DrainBatchSize = 50
	cfg.DrainBatchInterval = 10 * time.Millisecond
	cfg.DrainTimeout = 5 * time.Second
	if mutCfg != nil {
		mutCfg(&cfg)
	}

	signer, err := auth.NewSigner(auth.SignerOptions{
		ShardSecret: "relay-test-shard",
		NowFunc:     nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	revocations := auth.NewRevocationStore(cfg.TicketTTL+cfg.TicketGraceWindow, nowFn)
	guard := auth.NewAdminGuard(auth.AdminGuardOptions{
		AdminBaseURL:   cfg.AdminBaseURL,
		MaxQPS:         cfg.AdminMaxQPS,
		MaxBurst:       cfg.AdminMaxBurst,
		MaxConcurrency: cfg.AdminMaxConcurrency,
		Timeout:        cfg.AdminTimeout,
		CBThreshold:    cfg.AdminCBThreshold,
		CBOpenDuration: cfg.AdminCBOpenDuration,
		NowFunc:        nowFn,
	})
	brk := broker.NewMemoryBroker("test-node")
	h := hub.New(hub.Options{
		MaxHostsPerUser:    cfg.MaxHostsPerUser,
		MaxMobilesPerHost:  cfg.MaxMobilesHost,
		MaxHostsGlobal:     cfg.MaxHostsGlobal,
		DrainBatchSize:     cfg.DrainBatchSize,
		DrainBatchInterval: cfg.DrainBatchInterval,
		Signer:             signer,
		Revocations:        revocations,
		Broker:             brk,
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		NowFunc:            nowFn,
		PeerConfig: hub.PeerConfig{
			MaxFrameBytes:  cfg.MaxFrameBytes,
			MaxQueueFrames: cfg.MaxQueueFrames,
			MaxQueueBytes:  cfg.MaxQueueBytes,
			ReadTimeout:    cfg.WSReadTimeout,
			WriteWait:      cfg.WSWriteWait,
			PingInterval:   cfg.WSPingInterval,
		},
	})
	t.Cleanup(func() {
		h.Close()
		_ = brk.Close()
	})

	var presigner *media.Presigner
	if cfg.MediaConfigured() {
		presigner, err = media.NewPresigner(media.PresignerOptions{
			Endpoint:       cfg.MediaEndpoint,
			Bucket:         cfg.MediaBucket,
			Region:         cfg.MediaRegion,
			AccessKey:      cfg.MediaAccessKey,
			SecretKey:      cfg.MediaSecretKey,
			ForcePathStyle: cfg.MediaForcePathStyle,
			MaxBytes:       cfg.MaxMediaBytes,
			PresignTTL:     cfg.MediaPresignTTL,
			NowFunc:        nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	srv := New(Dependencies{
		Config:      cfg,
		Signer:      signer,
		Revocations: revocations,
		Guard:       guard,
		Broker:      brk,
		Hub:         h,
		Presigner:   presigner,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	return &testEnv{
		srv:         srv,
		httpSrv:     httpSrv,
		adminHits:   &adminHits,
		adminFail:   &adminFail,
		signer:      signer,
		revocations: revocations,
		hub:         h,
		now:         nowFn,
		advance:     advanceFn,
	}
}

func (e *testEnv) postTicket(t *testing.T, role, adminToken, deviceID, existingTicket string) (*http.Response, []byte) {
	t.Helper()
	payload := map[string]any{"role": role}
	if adminToken != "" {
		proof := map[string]any{"token": adminToken}
		if deviceID != "" {
			proof["headers"] = map[string]string{"x-dfcode-device-id": deviceID}
		}
		payload["proof"] = proof
	}
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, e.httpSrv.URL+"/v1/ticket", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if existingTicket != "" {
		req.Header.Set("Authorization", "Bearer "+existingTicket)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/ticket failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, body
}

func (e *testEnv) mustTicket(t *testing.T, role, adminToken, deviceID string) ticketResponse {
	t.Helper()
	resp, body := e.postTicket(t, role, adminToken, deviceID, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ticket, got %d: %s", resp.StatusCode, string(body))
	}
	var out ticketResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode ticket: %v", err)
	}
	return out
}

func (e *testEnv) dialWS(t *testing.T, rawQuery, ticket string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(e.httpSrv.URL, "http") + "/v1/ws?" + rawQuery
	hdr := http.Header{}
	if ticket != "" {
		hdr.Set("Authorization", "Bearer "+ticket)
	}
	return websocket.DefaultDialer.Dial(wsURL, hdr)
}

func readJSONFrame(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read WS frame failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("invalid JSON WS frame %q: %v", string(data), err)
	}
	return m
}

func TestTicketGraceRenewalUnderAdminOutage(t *testing.T) {
	env := newTestEnv(t, nil)

	// Forbidden capability check
	resp, body := env.postTicket(t, "mobile", "admin:user_forbidden:E9:org_1:Banned", "dev_1", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "ASSISTANT_RELAY_FORBIDDEN") {
		t.Fatalf("expected 403 ASSISTANT_RELAY_FORBIDDEN, got %d %s", resp.StatusCode, string(body))
	}

	// Normal ticket issuance
	t1 := env.mustTicket(t, "mobile", "admin:user_1:EMP01:org_1:Alice", "dev_m1")
	if t1.Ticket == "" || len(t1.ShardKey) != 8 || !strings.HasSuffix(t1.WSURL, "/v1/ws") {
		t.Fatalf("unexpected ticket response: %+v", t1)
	}
	if t1.Limits.MaxInlineFrameBytes != config.DefaultMaxFrameBytes || t1.Limits.MaxMediaBytes != 20971520 {
		t.Fatalf("unexpected limits: %+v", t1.Limits)
	}
	if t1.User.ID != "user_1" || t1.User.EmployeeID != "EMP01" || t1.User.OrgID != "org_1" || t1.User.Name != "Alice" {
		t.Fatalf("unexpected user block: %+v", t1.User)
	}

	// Trip Admin circuit breaker with 3 consecutive 503s (no existing ticket)
	env.adminFail.Store(true)
	for i := 0; i < 3; i++ {
		r, b := env.postTicket(t, "mobile", fmt.Sprintf("admin:u%d:E1:org_1:User", i), "dev_x", "")
		if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" || !strings.Contains(string(b), "ADMIN_UNAVAILABLE") {
			t.Fatalf("expected 503 ADMIN_UNAVAILABLE with Retry-After, got %d hdr=%v body=%s", r.StatusCode, r.Header, string(b))
		}
	}

	hitsBeforeGrace := env.adminHits.Load()

	// Advance clock 5 hours (ticket TTL=4h -> expired by 1h, still within 2h grace!)
	// Note: keep circuit open by tripping again after advancing or test grace while still valid + while expired within 2h
	rGrace1, bGrace1 := env.postTicket(t, "mobile", "admin:user_1:EMP01:org_1:Alice", "dev_m1", t1.Ticket)
	if rGrace1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 grace renewal while breaker open, got %d: %s", rGrace1.StatusCode, string(bGrace1))
	}
	if env.adminHits.Load() != hitsBeforeGrace {
		t.Fatalf("grace renewal must NOT hit Admin while circuit open! before=%d after=%d", hitsBeforeGrace, env.adminHits.Load())
	}
	var graceResp ticketResponse
	_ = json.Unmarshal(bGrace1, &graceResp)
	expectedGraceExp := env.now().Add(30 * time.Minute).Unix() * 1000
	if graceResp.ExpiresAt != expectedGraceExp {
		t.Fatalf("expected 30m grace renewal TTL (%d), got %d", expectedGraceExp, graceResp.ExpiresAt)
	}

	// Now advance clock 5h (t1 is expired by 1h, within 2h grace) and re-trip breaker
	env.advance(5 * time.Hour)
	for i := 0; i < 3; i++ {
		_, _ = env.postTicket(t, "mobile", fmt.Sprintf("admin:trip%d:E1:org_1:User", i), "", "")
	}
	hitsBeforeExpiredGrace := env.adminHits.Load()
	rGrace2, bGrace2 := env.postTicket(t, "mobile", "admin:user_1:EMP01:org_1:Alice", "dev_m1", t1.Ticket)
	if rGrace2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 grace renewal for within-2h-expired ticket, got %d: %s", rGrace2.StatusCode, string(bGrace2))
	}
	if env.adminHits.Load() != hitsBeforeExpiredGrace {
		t.Fatalf("within-2h grace renewal must not hit Admin while breaker open")
	}

	// Caller WITHOUT valid/grace ticket gets 503 + Retry-After
	rNoTicket, _ := env.postTicket(t, "mobile", "admin:user_2:E2:org_1:Bob", "", "")
	if rNoTicket.StatusCode != http.StatusServiceUnavailable || rNoTicket.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 503 with Retry-After, got %d", rNoTicket.StatusCode)
	}
}

func TestEndToEndMultiHostRoutingReauthFrameLimitAndOfflineHosts(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.MaxFrameBytes = 4096 // small frame cap to test 1009 enforcement easily
	})

	hostTicket := env.mustTicket(t, "host", "admin:user_1:EMP01:org_1:Alice", "dev_pc1")
	mobTicket := env.mustTicket(t, "mobile", "admin:user_1:EMP01:org_1:Alice", "dev_mob1")
	otherMobTicket := env.mustTicket(t, "mobile", "admin:user_2:EMP02:org_1:Bob", "dev_mob2")

	// After minting tickets, ZERO additional Admin calls should ever happen for /v1/hosts or /v1/ws!
	hitsAfterTickets := env.adminHits.Load()

	// Role mismatch on /v1/ws must fail 403 ROLE_MISMATCH
	_, resp, err := env.dialWS(t, "role=mobile&s="+hostTicket.ShardKey, hostTicket.Ticket)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 ROLE_MISMATCH when host ticket dials mobile, err=%v resp=%v", err, resp)
	}

	// Connect Host A (lower priority) & Host B (ownsAssistant + feishuCoexist -> preferred!)
	hostA, _, err := env.dialWS(t, "role=host&s="+hostTicket.ShardKey+"&hostId=eng_host_aaa", hostTicket.Ticket)
	if err != nil {
		t.Fatalf("dial hostA: %v", err)
	}
	defer hostA.Close()
	if f := readJSONFrame(t, hostA); f["type"] != "relay/ready" || f["hostId"] != "eng_host_aaa" {
		t.Fatalf("unexpected hostA ready frame: %+v", f)
	}

	hostB, _, err := env.dialWS(t, "role=host&s="+hostTicket.ShardKey+"&hostId=eng_host_bbb", hostTicket.Ticket)
	if err != nil {
		t.Fatalf("dial hostB: %v", err)
	}
	defer hostB.Close()
	_ = readJSONFrame(t, hostB)

	_ = hostA.WriteJSON(map[string]any{
		"type":          "relay/announce",
		"hostName":      "Backup-PC",
		"platform":      "darwin",
		"source":        "engine",
		"ownsAssistant": false,
		"feishuCoexist": false,
	})
	_ = hostB.WriteJSON(map[string]any{
		"type":               "relay/announce",
		"hostName":           "Primary-Feishu-PC",
		"platform":           "darwin",
		"source":             "feishu-engine",
		"engineVersion":      "1.2.3",
		"assistantSessionId": "ses_main_1",
		"ownsAssistant":      true,
		"feishuCoexist":      true,
	})
	time.Sleep(50 * time.Millisecond)

	// Verify both GET /v1/hosts AND backward-compat alias GET /api/v1/employee/assistant-relay/status
	for _, path := range []string{"/v1/hosts", "/api/v1/employee/assistant-relay/status"} {
		req, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+mobTicket.Ticket)
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v status=%v", path, err, r)
		}
		var st hub.StatusResponse
		_ = json.NewDecoder(r.Body).Decode(&st)
		_ = r.Body.Close()
		if !st.Online || st.PreferredHostID == nil || *st.PreferredHostID != "eng_host_bbb" || len(st.Hosts) != 2 {
			t.Fatalf("unexpected status from %s: %+v", path, st)
		}
		if st.Hosts[0].HostID != "eng_host_bbb" || st.Hosts[1].HostID != "eng_host_aaa" {
			t.Fatalf("unexpected host ordering from %s: %+v", path, st.Hosts)
		}
	}

	// Cross-account 404 isolation: Bob cannot connect to Alice's host
	_, respBob, errBob := env.dialWS(t, "role=mobile&s="+otherMobTicket.ShardKey+"&hostId=eng_host_bbb", otherMobTicket.Ticket)
	if errBob == nil || respBob == nil || respBob.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 ASSISTANT_HOST_OFFLINE for cross-account connect, err=%v resp=%v", errBob, respBob)
	}

	// Mobile 1 connects with hostId omitted -> auto-selects preferredHostId (eng_host_bbb)
	mob1, _, err := env.dialWS(t, "role=mobile&s="+mobTicket.ShardKey, mobTicket.Ticket)
	if err != nil {
		t.Fatalf("dial mob1: %v", err)
	}
	defer mob1.Close()

	hr1 := readJSONFrame(t, mob1)
	if hr1["type"] != "relay/host_ready" {
		t.Fatalf("expected relay/host_ready, got %+v", hr1)
	}
	hostObj := hr1["host"].(map[string]any)
	if hostObj["hostId"] != "eng_host_bbb" || hostObj["assistantSessionId"] != "ses_main_1" {
		t.Fatalf("unexpected host_ready payload: %+v", hostObj)
	}

	pj1 := readJSONFrame(t, hostB)
	if pj1["type"] != "relay/peer_joined" || pj1["employeeId"] != "EMP01" || pj1["deviceId"] != "dev_mob1" {
		t.Fatalf("unexpected peer_joined: %+v", pj1)
	}
	peer1 := pj1["peerId"].(string)

	// Mobile 2 also connects to eng_host_bbb (hostId=auto)
	mob2, _, err := env.dialWS(t, "role=mobile&s="+mobTicket.ShardKey+"&hostId=auto", mobTicket.Ticket)
	if err != nil {
		t.Fatalf("dial mob2: %v", err)
	}
	defer mob2.Close()
	_ = readJSONFrame(t, mob2) // host_ready
	pj2 := readJSONFrame(t, hostB)
	peer2 := pj2["peerId"].(string)

	// Strict per-peer routing: host sends relay/frame to peer1 ONLY; peer2 must NOT receive it!
	_ = hostB.WriteJSON(map[string]any{
		"type":    "relay/frame",
		"peerId":  peer1,
		"payload": `{"type":"rpc/response","id":"req1","ok":true,"result":{"secret":"only-for-mob1"}}`,
	})
	respMob1 := readJSONFrame(t, mob1)
	if respMob1["id"] != "req1" {
		t.Fatalf("mob1 did not receive targeted frame: %+v", respMob1)
	}

	// Host announces updated sessionId -> both mob1 and mob2 receive relay/host_updated
	_ = hostB.WriteJSON(map[string]any{
		"type":               "relay/announce",
		"assistantSessionId": "ses_main_2",
	})
	upd1 := readJSONFrame(t, mob1)
	upd2 := readJSONFrame(t, mob2)
	if upd1["type"] != "relay/host_updated" || upd2["type"] != "relay/host_updated" {
		t.Fatalf("expected relay/host_updated on both mobiles: %+v / %+v", upd1, upd2)
	}
	if upd2["host"].(map[string]any)["assistantSessionId"] != "ses_main_2" {
		t.Fatalf("mob2 got stale sessionId or leaked frame: %+v", upd2)
	}

	// Edge relay/ping handled at relay without waking host!
	_ = mob1.WriteJSON(map[string]any{"type": "relay/ping", "ts": 123456})
	pong := readJSONFrame(t, mob1)
	if pong["type"] != "relay/pong" || int64(pong["ts"].(float64)) != 123456 {
		t.Fatalf("unexpected relay/pong: %+v", pong)
	}

	// Mobile raw frame wrapped as relay/frame to host
	_ = mob1.WriteJSON(map[string]any{"type": "rpc/request", "id": "r2", "method": "assistant.open"})
	wrapped := readJSONFrame(t, hostB)
	if wrapped["type"] != "relay/frame" || wrapped["peerId"] != peer1 || !strings.Contains(wrapped["payload"].(string), `"assistant.open"`) {
		t.Fatalf("unexpected wrapped mobile frame: %+v", wrapped)
	}

	// relay/reauth on both host and mobile (offline Ed25519 verification!)
	env.advance(30 * time.Minute)
	newHostTok, newHostExp, _, _ := env.signer.Sign(auth.TicketClaims{
		Sub: "user_1", Emp: "EMP01", Org: "org_1", Dev: "dev_pc1", Role: "host", AG: 1,
	}, 4*time.Hour)
	_ = hostB.WriteJSON(map[string]any{"type": "relay/reauth", "ticket": newHostTok})
	reauthHost := readJSONFrame(t, hostB)
	if reauthHost["type"] != "relay/reauth_ok" || int64(reauthHost["expiresAt"].(float64)) != newHostExp {
		t.Fatalf("unexpected host reauth_ok: %+v", reauthHost)
	}

	newMobTok, newMobExp, _, _ := env.signer.Sign(auth.TicketClaims{
		Sub: "user_1", Emp: "EMP01", Org: "org_1", Dev: "dev_mob1", Role: "mobile", AG: 1,
	}, 4*time.Hour)
	_ = mob1.WriteJSON(map[string]any{"type": "relay/reauth", "ticket": newMobTok})
	reauthMob := readJSONFrame(t, mob1)
	if reauthMob["type"] != "relay/reauth_ok" || int64(reauthMob["expiresAt"].(float64)) != newMobExp {
		t.Fatalf("unexpected mobile reauth_ok: %+v", reauthMob)
	}

	// Host relay/close_peer closes ONLY peer2 with 1000
	_ = hostB.WriteJSON(map[string]any{"type": "relay/close_peer", "peerId": peer2, "reason": "done"})
	_ = mob2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, errMob2 := mob2.ReadMessage()
	if !websocket.IsCloseError(errMob2, websocket.CloseNormalClosure) {
		t.Fatalf("expected mob2 close 1000, got %v", errMob2)
	}

	// Frame size cap enforcement (MaxFrameBytes = 4096): oversized frame from mob1 triggers Close 1009!
	oversized := strings.Repeat("A", 5000)
	_ = mob1.WriteMessage(websocket.TextMessage, []byte(oversized))
	_ = mob1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, errOversize := mob1.ReadMessage()
	if !websocket.IsCloseError(errOversize, websocket.CloseMessageTooBig) {
		t.Fatalf("expected Close 1009 on oversized frame, got %v", errOversize)
	}

	// Confirm ZERO Admin hits happened during all /v1/hosts, /v1/ws, ping, routing, and reauth operations!
	if env.adminHits.Load() != hitsAfterTickets {
		t.Fatalf("expected 0 Admin hits after ticket minting, got %d extra hits", env.adminHits.Load()-hitsAfterTickets)
	}
}

func TestInternalRevokeKicksSocketsImmediately(t *testing.T) {
	env := newTestEnv(t, nil)

	hostTok := env.mustTicket(t, "host", "admin:user_rev:EMP1:org_1:Alice:1", "dev_pc")
	mobDev1 := env.mustTicket(t, "mobile", "admin:user_rev:EMP1:org_1:Alice:1", "dev_m1")
	mobDev2 := env.mustTicket(t, "mobile", "admin:user_rev:EMP1:org_1:Alice:2", "dev_m2")

	hostConn, _, err := env.dialWS(t, "role=host&s="+hostTok.ShardKey+"&hostId=eng_rev_host1", hostTok.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn.Close()
	_ = readJSONFrame(t, hostConn)

	m1Conn, _, err := env.dialWS(t, "role=mobile&s="+mobDev1.ShardKey, mobDev1.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer m1Conn.Close()
	_ = readJSONFrame(t, m1Conn)
	_ = readJSONFrame(t, hostConn) // peer_joined

	m2Conn, _, err := env.dialWS(t, "role=mobile&s="+mobDev2.ShardKey, mobDev2.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer m2Conn.Close()
	_ = readJSONFrame(t, m2Conn)
	_ = readJSONFrame(t, hostConn) // peer_joined

	// Unsigned / wrong-signature revoke MUST be rejected with 401
	badReq, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/internal/revoke", strings.NewReader(`{"userId":"user_rev"}`))
	badReq.Header.Set("X-Relay-Internal-Signature", strings.Repeat("0", 64))
	badResp, _ := http.DefaultClient.Do(badReq)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad HMAC signature, got %d", badResp.StatusCode)
	}

	// Signed revoke targeting minAuthGeneration=2 kicks host (ag=1) and m1 (ag=1) in <1s,
	// while m2 (ag=2) was NOT revoked (Wait: host disconnect closes remaining mobiles with 4001! Let's test device-only first so m2 stays alive!)
	sendSignedRevoke := func(payload map[string]any) map[string]any {
		raw, _ := json.Marshal(payload)
		mac := hmac.New(sha256.New, []byte("test-internal-hmac-secret"))
		mac.Write(raw)
		sig := hex.EncodeToString(mac.Sum(nil))
		req, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/internal/revoke", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Relay-Internal-Signature", sig)
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("POST /internal/revoke failed: err=%v resp=%v", err, r)
		}
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		return out
	}

	// 1. Revoke ONLY dev_m1 -> m1 kicked with 4401 in <1s; m2 stays alive and can ping!
	start := time.Now()
	res1 := sendSignedRevoke(map[string]any{"userId": "user_rev", "deviceId": "dev_m1"})
	if int(res1["closedConnections"].(float64)) != 1 {
		t.Fatalf("expected 1 closed connection for dev_m1, got %+v", res1)
	}
	_ = m1Conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, errM1 := m1Conn.ReadMessage()
	if !websocket.IsCloseError(errM1, hub.CloseCodeRevoked) {
		t.Fatalf("expected m1 closed with 4401, got %v", errM1)
	}
	if time.Since(start) >= time.Second {
		t.Fatalf("revocation kick exceeded 1s: %v", time.Since(start))
	}

	// Revoked ticket is immediately blocked offline on /v1/hosts
	hReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/hosts", nil)
	hReq.Header.Set("Authorization", "Bearer "+mobDev1.Ticket)
	hResp, _ := http.DefaultClient.Do(hReq)
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked ticket rejected on /v1/hosts with 401, got %d", hResp.StatusCode)
	}

	// m2 (dev_m2) is completely unaffected!
	_ = m2Conn.WriteJSON(map[string]any{"type": "relay/ping", "ts": 777})
	if p := readJSONFrame(t, m2Conn); p["type"] != "relay/pong" {
		t.Fatalf("expected m2 still alive, got %+v", p)
	}

	// 2. Revoke minAuthGeneration=2 -> kicks host (ag=1) with 4401!
	sendSignedRevoke(map[string]any{"userId": "user_rev", "minAuthGeneration": 2})
	_ = hostConn.SetReadDeadline(time.Now().Add(time.Second))
	// Drain any pending peer_left before expecting close 4401
	var hostErr error
	for i := 0; i < 4; i++ {
		_, _, hostErr = hostConn.ReadMessage()
		if hostErr != nil {
			break
		}
	}
	if !websocket.IsCloseError(hostErr, hub.CloseCodeRevoked) {
		t.Fatalf("expected host closed with 4401 on minAuthGeneration=2, got %v", hostErr)
	}
}

func TestGracefulDrainReadyzAnd1012(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.DrainPreDelay = 60 * time.Millisecond
		cfg.DrainBatchSize = 2
		cfg.DrainBatchInterval = 15 * time.Millisecond
	})

	// /healthz & /readyz initially 200
	rHealth, _ := http.Get(env.httpSrv.URL + "/healthz")
	_ = rHealth.Body.Close()
	rReady, _ := http.Get(env.httpSrv.URL + "/readyz")
	_ = rReady.Body.Close()
	if rHealth.StatusCode != 200 || rReady.StatusCode != 200 {
		t.Fatalf("expected 200 healthz/readyz, got %d/%d", rHealth.StatusCode, rReady.StatusCode)
	}

	hostTok := env.mustTicket(t, "host", "admin:user_d:E1:org_1:Drain", "dev_1")
	mobTok := env.mustTicket(t, "mobile", "admin:user_d:E1:org_1:Drain", "dev_2")

	hostConn, _, err := env.dialWS(t, "role=host&s="+hostTok.ShardKey+"&hostId=eng_drain_01", hostTok.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn.Close()
	_ = readJSONFrame(t, hostConn)

	mobConn, _, err := env.dialWS(t, "role=mobile&s="+mobTok.ShardKey, mobTok.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer mobConn.Close()
	_ = readJSONFrame(t, mobConn)
	_ = readJSONFrame(t, hostConn) // peer_joined

	drainDone := make(chan int, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		drainDone <- env.srv.GracefulDrain(ctx)
	}()

	// Immediately during pre-delay, /readyz flips to 503 and new WS upgrades are rejected with 503!
	time.Sleep(15 * time.Millisecond)
	rDraining, _ := http.Get(env.httpSrv.URL + "/readyz")
	_ = rDraining.Body.Close()
	if rDraining.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 while draining, got %d", rDraining.StatusCode)
	}
	_, wsResp, wsErr := env.dialWS(t, "role=host&s="+hostTok.ShardKey+"&hostId=eng_drain_02", hostTok.Ticket)
	if wsErr == nil || wsResp == nil || wsResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on new WS while draining, err=%v resp=%v", wsErr, wsResp)
	}

	// Both host and mobile MUST receive relay/drain (retryAfterMs in 200..3000) followed by WS Close 1012!
	verifyDrained := func(name string, conn *websocket.Conn) {
		drainFrame := readJSONFrame(t, conn)
		if drainFrame["type"] != "relay/drain" || drainFrame["reason"] != "server_restart" {
			t.Fatalf("%s expected relay/drain frame, got %+v", name, drainFrame)
		}
		retryMs := int(drainFrame["retryAfterMs"].(float64))
		if retryMs < 200 || retryMs > 3000 {
			t.Fatalf("%s retryAfterMs out of [200..3000]: %d", name, retryMs)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _, err := conn.ReadMessage()
		if !websocket.IsCloseError(err, websocket.CloseServiceRestart) {
			t.Fatalf("%s expected WS Close 1012, got %v", name, err)
		}
	}

	verifyDrained("host", hostConn)
	verifyDrained("mobile", mobConn)

	if count := <-drainDone; count != 2 {
		t.Fatalf("expected 2 drained connections, got %d", count)
	}
}

func TestMediaPresignEndpointsUnconfiguredAndConfigured(t *testing.T) {
	// 1. Unconfigured -> 501 MEDIA_OFFLOAD_UNCONFIGURED
	envOff := newTestEnv(t, nil)
	tokOff := envOff.mustTicket(t, "mobile", "admin:user_m:E1:org_1:Media", "dev_1")
	req, _ := http.NewRequest(http.MethodPost, envOff.httpSrv.URL+"/v1/media/presign-put", strings.NewReader(`{"contentType":"image/png","sizeBytes":100}`))
	req.Header.Set("Authorization", "Bearer "+tokOff.Ticket)
	r, _ := http.DefaultClient.Do(req)
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotImplemented || !strings.Contains(string(body), "MEDIA_OFFLOAD_UNCONFIGURED") {
		t.Fatalf("expected 501 MEDIA_OFFLOAD_UNCONFIGURED, got %d %s", r.StatusCode, string(body))
	}

	// 2. Configured -> PUT & GET with strict cross-user isolation
	envOn := newTestEnv(t, func(cfg *config.Config) {
		cfg.MediaEndpoint = "https://s3.example.com"
		cfg.MediaBucket = "relay-bucket"
		cfg.MediaRegion = "us-east-1"
		cfg.MediaAccessKey = "AK_TEST"
		cfg.MediaSecretKey = "SK_TEST"
	})
	tokA := envOn.mustTicket(t, "mobile", "admin:user_a:E1:org_1:Alice", "dev_a")
	tokB := envOn.mustTicket(t, "mobile", "admin:user_b:E2:org_1:Bob", "dev_b")

	putReq, _ := http.NewRequest(http.MethodPost, envOn.httpSrv.URL+"/v1/media/presign-put", strings.NewReader(`{"contentType":"image/jpeg","sizeBytes":2048,"filename":"pic.jpg"}`))
	putReq.Header.Set("Authorization", "Bearer "+tokA.Ticket)
	putResp, _ := http.DefaultClient.Do(putReq)
	var putOut media.PresignPutResponse
	_ = json.NewDecoder(putResp.Body).Decode(&putOut)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK || !strings.HasPrefix(putOut.Key, "orgs/org_1/users/user_a/") || !strings.Contains(putOut.URL, "X-Amz-Signature=") {
		t.Fatalf("unexpected presign-put: status=%d out=%+v", putResp.StatusCode, putOut)
	}

	// Cross-user GET by Bob for Alice's key MUST return 403 MEDIA_KEY_FORBIDDEN
	getBody, _ := json.Marshal(map[string]string{"key": putOut.Key})
	getReqBob, _ := http.NewRequest(http.MethodPost, envOn.httpSrv.URL+"/v1/media/presign-get", bytes.NewReader(getBody))
	getReqBob.Header.Set("Authorization", "Bearer "+tokB.Ticket)
	getRespBob, _ := http.DefaultClient.Do(getReqBob)
	_ = getRespBob.Body.Close()
	if getRespBob.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 MEDIA_KEY_FORBIDDEN for Bob, got %d", getRespBob.StatusCode)
	}

	// Owner GET by Alice succeeds
	getReqAlice, _ := http.NewRequest(http.MethodPost, envOn.httpSrv.URL+"/v1/media/presign-get", bytes.NewReader(getBody))
	getReqAlice.Header.Set("Authorization", "Bearer "+tokA.Ticket)
	getRespAlice, _ := http.DefaultClient.Do(getReqAlice)
	_ = getRespAlice.Body.Close()
	if getRespAlice.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 presign-get for Alice, got %d", getRespAlice.StatusCode)
	}
}

func TestConcurrentWSLoad(t *testing.T) {
	// 500 concurrent WebSockets (250 hosts + 250 mobiles across 250 users),
	// safe and fast even under `-race`.
	const pairs = 250

	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.MaxHostsGlobal = 10000
	})

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	start := time.Now()
	var wg sync.WaitGroup
	var errCount atomic.Int32
	var delivered atomic.Int32

	// Pre-sign tickets offline (simulating clients with valid Ed25519 tickets)
	type pairCred struct {
		userID  string
		hostID  string
		shard   string
		hostTok string
		mobTok  string
	}
	creds := make([]pairCred, pairs)
	for i := 0; i < pairs; i++ {
		uid := fmt.Sprintf("load_user_%04d", i)
		hid := fmt.Sprintf("eng_load_%04d", i)
		hTok, _, _, _ := env.signer.Sign(auth.TicketClaims{Sub: uid, Emp: "E", Org: "org_1", Role: "host", AG: 1}, time.Hour)
		mTok, _, _, _ := env.signer.Sign(auth.TicketClaims{Sub: uid, Emp: "E", Org: "org_1", Role: "mobile", AG: 1}, time.Hour)
		creds[i] = pairCred{
			userID:  uid,
			hostID:  hid,
			shard:   env.signer.ShardKey(uid),
			hostTok: hTok,
			mobTok:  mTok,
		}
	}

	// Keep connections open until all pairs have connected and echoed a frame to verify true peak concurrency.
	allConnected := make(chan struct{})
	var readyCount atomic.Int32

	dialer := &websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	wsBase := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + "/v1/ws"

	for i := 0; i < pairs; i++ {
		wg.Add(1)
		go func(c pairCred) {
			defer wg.Done()

			hHdr := http.Header{"Authorization": {"Bearer " + c.hostTok}}
			hConn, _, err := dialer.Dial(fmt.Sprintf("%s?role=host&s=%s&hostId=%s", wsBase, c.shard, c.hostID), hHdr)
			if err != nil {
				errCount.Add(1)
				return
			}
			defer hConn.Close()
			_ = hConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, _, err := hConn.ReadMessage(); err != nil { // relay/ready
				errCount.Add(1)
				return
			}

			mHdr := http.Header{"Authorization": {"Bearer " + c.mobTok}}
			mConn, _, err := dialer.Dial(fmt.Sprintf("%s?role=mobile&s=%s&hostId=%s", wsBase, c.shard, c.hostID), mHdr)
			if err != nil {
				errCount.Add(1)
				return
			}
			defer mConn.Close()
			_ = mConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, _, err := mConn.ReadMessage(); err != nil { // relay/host_ready
				errCount.Add(1)
				return
			}

			// Host reads peer_joined
			_, pjBytes, err := hConn.ReadMessage()
			if err != nil {
				errCount.Add(1)
				return
			}
			var pj struct {
				PeerID string `json:"peerId"`
			}
			_ = json.Unmarshal(pjBytes, &pj)

			// Mobile sends raw RPC -> Host receives relay/frame -> Host replies relay/frame -> Mobile receives reply
			wantPayload := `{"type":"rpc/request","id":"load_1","user":"` + c.userID + `"}`
			if err := mConn.WriteMessage(websocket.TextMessage, []byte(wantPayload)); err != nil {
				errCount.Add(1)
				return
			}
			_, frameBytes, err := hConn.ReadMessage()
			if err != nil {
				errCount.Add(1)
				return
			}
			var envFrame struct {
				PeerID  string `json:"peerId"`
				Payload string `json:"payload"`
			}
			_ = json.Unmarshal(frameBytes, &envFrame)
			if envFrame.PeerID != pj.PeerID || envFrame.Payload != wantPayload {
				errCount.Add(1)
				return
			}

			replyBytes, _ := json.Marshal(map[string]any{
				"type":    "relay/frame",
				"peerId":  pj.PeerID,
				"payload": `{"type":"rpc/response","id":"load_1","ok":true}`,
			})
			if err := hConn.WriteMessage(websocket.TextMessage, replyBytes); err != nil {
				errCount.Add(1)
				return
			}
			_, mobReply, err := mConn.ReadMessage()
			if err != nil || !strings.Contains(string(mobReply), `"ok":true`) {
				errCount.Add(1)
				return
			}

			delivered.Add(1)
			if readyCount.Add(1) == pairs {
				close(allConnected)
			}
			select {
			case <-allConnected:
			case <-time.After(10 * time.Second):
			}
		}(creds[i])
	}

	wg.Wait()
	elapsed := time.Since(start)

	if errCount.Load() != 0 {
		t.Fatalf("load test had %d errors (delivered=%d/%d)", errCount.Load(), delivered.Load(), pairs)
	}
	if delivered.Load() != pairs {
		t.Fatalf("expected %d roundtrips, got %d", pairs, delivered.Load())
	}

	// Verify zero room/peer leaks after all 500 sockets close!
	deadline := time.Now().Add(3 * time.Second)
	for {
		hCnt, mCnt := env.hub.Stats()
		if hCnt == 0 && mCnt == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked peers after close: hosts=%d mobiles=%d", hCnt, mCnt)
		}
		time.Sleep(25 * time.Millisecond)
	}

	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	t.Logf("ConcurrentWSLoad: %d sockets (%d pairs) roundtripped & cleaned up in %v; heapAlloc before=%dKB after=%dKB",
		pairs*2, pairs, elapsed, memBefore.HeapAlloc/1024, memAfter.HeapAlloc/1024)
}
