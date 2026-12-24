package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

type ssoTestEnv struct {
	*testEnv
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	kid       string
	jwksSrv   *httptest.Server
	issuer    string
	adminHits *atomic.Int32
}

func newSSOTestEnv(t *testing.T, authMode, brand string, withMedia bool) *ssoTestEnv {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate jwks key: %v", err)
	}
	kid := "admin-k1"
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": kid,
				"use": "sig",
				"alg": "EdDSA",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	t.Cleanup(jwksSrv.Close)

	var adminHits atomic.Int32
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminHits.Add(1)
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(tok, ":")
		if len(parts) < 5 || parts[0] != "legacy" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"bad legacy token"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":             parts[1],
			"employeeId":     parts[2],
			"orgId":          parts[3],
			"name":           parts[4],
			"authGeneration": 1,
		})
	}))
	t.Cleanup(adminSrv.Close)

	cfg := config.Default()
	cfg.Brand = brand
	cfg.AuthMode = authMode
	cfg.AdminBaseURL = adminSrv.URL
	cfg.AdminJWKSURL = jwksSrv.URL
	cfg.AdminIssuer = "https://user.sayreason.ai"
	cfg.AdminAudience = "assistant-relay"
	if withMedia {
		cfg.MediaEndpoint = "https://s3.example.com"
		cfg.MediaBucket = "sr-bucket"
		cfg.MediaRegion = "us-east-1"
		cfg.MediaAccessKey = "AK"
		cfg.MediaSecretKey = "SK"
	}

	signer, err := auth.NewSigner(auth.SignerOptions{Brand: brand, ShardSecret: "sso-shard-secret"})
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	revocations := auth.NewRevocationStore(time.Hour, nil)
	guard := auth.NewAdminGuard(auth.AdminGuardOptions{AdminBaseURL: adminSrv.URL})
	jwksVerifier, err := auth.NewJWKSVerifier(auth.JWKSVerifierOptions{
		JWKSURL:  jwksSrv.URL,
		Issuer:   cfg.AdminIssuer,
		Audience: cfg.AdminAudience,
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}
	brk := broker.NewMemoryBroker("node-sso")
	h := hub.New(hub.Options{
		BrandDisplayName: cfg.BrandDisplayName(),
		Signer:           signer,
		Revocations:      revocations,
		Broker:           brk,
	})
	t.Cleanup(h.Close)

	var presigner *media.Presigner
	if withMedia {
		presigner, err = media.NewPresigner(media.PresignerOptions{
			Endpoint:       cfg.MediaEndpoint,
			Bucket:         cfg.MediaBucket,
			Region:         cfg.MediaRegion,
			AccessKey:      cfg.MediaAccessKey,
			SecretKey:      cfg.MediaSecretKey,
			ForcePathStyle: true,
		})
		if err != nil {
			t.Fatalf("NewPresigner: %v", err)
		}
	}

	srv := New(Dependencies{
		Config:      cfg,
		Signer:      signer,
		Revocations: revocations,
		Guard:       guard,
		JWKS:        jwksVerifier,
		Broker:      brk,
		Hub:         h,
		Presigner:   presigner,
	})
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	return &ssoTestEnv{
		testEnv: &testEnv{
			srv:         srv,
			httpSrv:     httpSrv,
			signer:      signer,
			revocations: revocations,
			hub:         h,
		},
		pub:       pub,
		priv:      priv,
		kid:       kid,
		jwksSrv:   jwksSrv,
		issuer:    cfg.AdminIssuer,
		adminHits: &adminHits,
	}
}

func (e *ssoTestEnv) signAdminJWT(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{"alg": "EdDSA", "typ": typ, "kid": e.kid}
	hb, _ := json.Marshal(hdr)
	pb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig := ed25519.Sign(e.priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (e *ssoTestEnv) mustDialHost(t *testing.T, hostID, ticket string) *websocket.Conn {
	t.Helper()
	conn, resp, err := e.dialWS(t, "role=host&hostId="+url.QueryEscape(hostID), ticket)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dial host %s failed (status=%d): %v", hostID, status, err)
	}
	return conn
}

func (e *ssoTestEnv) exchangeSSO(t *testing.T, path, role, jwtToken string, asProof bool) (*http.Response, ticketResponse) {
	t.Helper()
	var bodyMap map[string]any
	if asProof {
		bodyMap = map[string]any{"role": role, "proof": map[string]any{"token": jwtToken}}
	} else {
		bodyMap = map[string]any{"role": role}
	}
	raw, _ := json.Marshal(bodyMap)
	req, _ := http.NewRequest(http.MethodPost, e.httpSrv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if !asProof {
		req.Header.Set("Authorization", "Bearer "+jwtToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	var out ticketResponse
	if resp.StatusCode == http.StatusOK {
		_ = json.NewDecoder(resp.Body).Decode(&out)
	}
	_ = resp.Body.Close()
	return resp, out
}

func TestPhaseB_JWKSOnlyAndHybridAndSayreasonBrand(t *testing.T) {
	// 1. jwks_only mode with SAYREASON_BRAND=sayreason
	env := newSSOTestEnv(t, config.AuthModeJWKSOnly, config.BrandSayreason, true)

	// Verify /healthz reports sayreason brand & jwks-sso feature
	hResp, err := http.Get(env.httpSrv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if health["service"] != "sayreason-relay" || health["brand"] != "sayreason" || health["authMode"] != "jwks_only" {
		t.Fatalf("unexpected healthz payload: %+v", health)
	}

	now := time.Now().Unix()
	hostJWT := env.signAdminJWT(t, "JWT", map[string]any{
		"iss":          env.issuer,
		"aud":          "assistant-relay",
		"sub":          "u_1",
		"org_id":       "org_alpha",
		"employee_id":  "SR001",
		"name":         "Alpha Host",
		"device_id":    "dev_h1",
		"auth_gen":     2,
		"scope":        "openid assistant:host relay:connect",
		"entitlements": map[string]any{"personalAgent": true},
		"iat":          now,
		"exp":          now + 900,
	})
	// Exchange via POST /v1/session (Bearer) AND POST /v1/ticket (proof.token)
	r1, t1 := env.exchangeSSO(t, "/v1/session", "host", hostJWT, false)
	if r1.StatusCode != http.StatusOK || t1.User.OrgID != "org_alpha" {
		t.Fatalf("expected /v1/session 200, got %d %+v", r1.StatusCode, t1)
	}
	r2, t2 := env.exchangeSSO(t, "/v1/ticket", "host", hostJWT, true)
	if r2.StatusCode != http.StatusOK || t2.User.OrgID != "org_alpha" {
		t.Fatalf("expected /v1/ticket proof-JWT 200, got %d %+v", r2.StatusCode, t2)
	}
	if env.adminHits.Load() != 0 {
		t.Fatalf("jwks_only must never call AdminGuard, got %d hits", env.adminHits.Load())
	}

	// Legacy proof MUST be rejected in jwks_only mode
	rLegacy, _ := env.exchangeSSO(t, "/v1/ticket", "host", "legacy:u_1:E1:org_alpha:Alice", true)
	if rLegacy.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected legacy proof rejected with 401 in jwks_only, got %d", rLegacy.StatusCode)
	}

	// Offline WS error message uses Sayreason brand (zero DFCode leak)
	mobJWT := env.signAdminJWT(t, "JWT", map[string]any{
		"iss":    env.issuer,
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"org_id": "org_alpha",
		"scope":  "assistant:mobile",
		"iat":    now,
		"exp":    now + 900,
	})
	_, mobTicket := env.exchangeSSO(t, "/v1/session", "client", mobJWT, false)
	wsReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/ws?role=client", nil)
	wsReq.Header.Set("Authorization", "Bearer "+mobTicket.Ticket)
	wsResp, _ := http.DefaultClient.Do(wsReq)
	wsBody := new(bytes.Buffer)
	_, _ = wsBody.ReadFrom(wsResp.Body)
	_ = wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusNotFound || !strings.Contains(wsBody.String(), "Sayreason") || strings.Contains(wsBody.String(), "DFCode") {
		t.Fatalf("expected brand-clean Sayreason offline message, got %d %s", wsResp.StatusCode, wsBody.String())
	}

	// 2. hybrid mode accepts BOTH EdDSA Admin JWT (0 AdminGuard hits) and legacy proof (AdminGuard)
	hyb := newSSOTestEnv(t, config.AuthModeHybrid, config.BrandSayreason, false)
	hybJWT := hyb.signAdminJWT(t, "JWT", map[string]any{
		"iss":    hyb.issuer,
		"aud":    "assistant-relay",
		"sub":    "u_hyb",
		"org_id": "org_h",
		"scope":  "assistant:host",
		"iat":    now,
		"exp":    now + 900,
	})
	rHybSSO, _ := hyb.exchangeSSO(t, "/v1/session", "host", hybJWT, false)
	if rHybSSO.StatusCode != http.StatusOK || hyb.adminHits.Load() != 0 {
		t.Fatalf("expected hybrid SSO 200 with 0 AdminGuard hits, got %d hits=%d", rHybSSO.StatusCode, hyb.adminHits.Load())
	}
	rHybLeg, tHybLeg := hyb.exchangeSSO(t, "/v1/ticket", "host", "legacy:u_leg:E9:org_leg:Legacy", true)
	if rHybLeg.StatusCode != http.StatusOK || tHybLeg.User.OrgID != "org_leg" || hyb.adminHits.Load() != 1 {
		t.Fatalf("expected hybrid legacy fallback 200 with 1 AdminGuard hit, got %d hits=%d", rHybLeg.StatusCode, hyb.adminHits.Load())
	}

	// Hybrid mode MUST NOT forward forged EdDSA proof tokens to AdminGuard
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	hdrB, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": hyb.kid})
	payB, _ := json.Marshal(map[string]any{"iss": hyb.issuer, "aud": "assistant-relay", "sub": "u_x", "org_id": "org_h", "scope": "assistant:host", "exp": now + 600})
	inp := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	forgedEdDSA := inp + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(otherPriv, []byte(inp)))
	rForged, _ := hyb.exchangeSSO(t, "/v1/ticket", "host", forgedEdDSA, true)
	if rForged.StatusCode != http.StatusUnauthorized || hyb.adminHits.Load() != 1 {
		t.Fatalf("expected forged EdDSA proof rejected 401 without hitting AdminGuard, got status=%d hits=%d", rForged.StatusCode, hyb.adminHits.Load())
	}

	// Engine attemptGraceRenewal(): POST /v1/ticket with Bearer <existingTicket> and {"role":"host"} succeeds in jwks_only & hybrid!
	graceReq, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/ticket", strings.NewReader(`{"role":"host"}`))
	graceReq.Header.Set("Content-Type", "application/json")
	graceReq.Header.Set("Authorization", "Bearer "+t1.Ticket)
	graceResp, _ := http.DefaultClient.Do(graceReq)
	var graceOut ticketResponse
	_ = json.NewDecoder(graceResp.Body).Decode(&graceOut)
	_ = graceResp.Body.Close()
	if graceResp.StatusCode != http.StatusOK || graceOut.Ticket == "" {
		t.Fatalf("expected jwks_only grace renewal 200, got %d %+v", graceResp.StatusCode, graceOut)
	}
	graceClaims, err := env.signer.Verify(graceOut.Ticket)
	if err != nil || graceClaims.GraceUntil <= 0 {
		t.Fatalf("expected bounded GraceUntil on grace-renewed ticket, got claims=%+v err=%v", graceClaims, err)
	}
}

func TestPhaseB_StrictOrgIsolationAndStrategyAAnnounce(t *testing.T) {
	env := newSSOTestEnv(t, config.AuthModeJWKSOnly, config.BrandSayreason, true)
	now := time.Now().Unix()

	// Same userId "u_shared" in TWO DIFFERENT organizations: org_alpha vs org_beta
	mint := func(org, role, scope, dev string) ticketResponse {
		tok := env.signAdminJWT(t, "JWT", map[string]any{
			"iss":       env.issuer,
			"aud":       "assistant-relay",
			"sub":       "u_shared",
			"org_id":    org,
			"device_id": dev,
			"auth_gen":  1,
			"scope":     scope,
			"iat":       now,
			"exp":       now + 900,
		})
		r, out := env.exchangeSSO(t, "/v1/session", role, tok, false)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("mint %s %s failed: %d", org, role, r.StatusCode)
		}
		return out
	}

	alphaHost := mint("org_alpha", "host", "assistant:host", "dev_alpha_h")
	alphaMob := mint("org_alpha", "mobile", "assistant:mobile", "dev_alpha_m")
	betaMob := mint("org_beta", "mobile", "assistant:mobile", "dev_beta_m")

	// Connect alpha host and send Strategy A relay/announce
	hConn := env.mustDialHost(t, "host_alpha_01", alphaHost.Ticket)
	defer hConn.Close()
	_ = readJSONFrame(t, hConn) // relay/ready
	announce, _ := json.Marshal(map[string]any{
		"type":               "relay/announce",
		"protocolVersion":    1,
		"capabilities":       map[string]bool{"pa": true, "explicitDirectory": true, "messageIdempotency": true, " bad key ": true},
		"hostName":           "Alpha Mac",
		"platform":           "darwin",
		"source":             "engine",
		"brand":              "sayreason",
		"assistantSessionId": "ses_alpha_1",
		"ownsAssistant":      true,
		"ownerEpoch":         7,
		"ownerPid":           4242,
		"supportedModes":     []string{"pa", "session"},
	})
	if err := hConn.WriteMessage(websocket.TextMessage, announce); err != nil {
		t.Fatalf("write announce: %v", err)
	}
	time.Sleep(40 * time.Millisecond)

	// 1. org_alpha sees the host with Strategy A + RPC v1 protocolVersion/capabilities fields
	alphaStatus := getHostsStatus(t, env.httpSrv.URL, alphaMob.Ticket)
	if !alphaStatus.Online || len(alphaStatus.Hosts) != 1 {
		t.Fatalf("expected org_alpha to see 1 host, got %+v", alphaStatus)
	}
	gotMeta := alphaStatus.Hosts[0]
	if gotMeta.Brand != "sayreason" || gotMeta.OwnerEpoch == nil || *gotMeta.OwnerEpoch != 7 || gotMeta.OwnerPid == nil || *gotMeta.OwnerPid != 4242 || len(gotMeta.SupportedModes) != 2 {
		t.Fatalf("Strategy A HostMeta fields lost: %+v", gotMeta)
	}
	if gotMeta.ProtocolVersion != 1 || !gotMeta.Capabilities["pa"] || !gotMeta.Capabilities["explicitDirectory"] || !gotMeta.Capabilities["messageIdempotency"] {
		t.Fatalf("RPC v1 protocolVersion/capabilities lost: %+v", gotMeta)
	}
	if _, leaked := gotMeta.Capabilities[" bad key "]; leaked {
		t.Fatalf("invalid capability key should have been filtered out: %+v", gotMeta.Capabilities)
	}

	// 2. org_beta (SAME sub="u_shared"!) MUST see 0 hosts and get 404 connecting to host_alpha_01
	betaStatus := getHostsStatus(t, env.httpSrv.URL, betaMob.Ticket)
	if betaStatus.Online || len(betaStatus.Hosts) != 0 {
		t.Fatalf("CROSS-ORG LEAK: org_beta saw hosts %+v", betaStatus)
	}
	wsReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/ws?role=mobile&hostId=host_alpha_01", nil)
	wsReq.Header.Set("Authorization", "Bearer "+betaMob.Ticket)
	wsResp, _ := http.DefaultClient.Do(wsReq)
	_ = wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected org_beta WS connect to org_alpha host rejected 404, got %d", wsResp.StatusCode)
	}

	// 3. Cross-org S3 media isolation (same sub="u_shared"!)
	putReq, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/media/presign-put", strings.NewReader(`{"contentType":"image/png","sizeBytes":512,"filename":"a.png"}`))
	putReq.Header.Set("Authorization", "Bearer "+alphaMob.Ticket)
	putResp, _ := http.DefaultClient.Do(putReq)
	var putOut media.PresignPutResponse
	_ = json.NewDecoder(putResp.Body).Decode(&putOut)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK || !strings.HasPrefix(putOut.Key, "orgs/org_alpha/users/u_shared/") {
		t.Fatalf("expected org-scoped media prefix, got %d %+v", putResp.StatusCode, putOut)
	}

	getBody, _ := json.Marshal(map[string]string{"key": putOut.Key})
	getBetaReq, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/media/presign-get", bytes.NewReader(getBody))
	getBetaReq.Header.Set("Authorization", "Bearer "+betaMob.Ticket)
	getBetaResp, _ := http.DefaultClient.Do(getBetaReq)
	_ = getBetaResp.Body.Close()
	if getBetaResp.StatusCode != http.StatusForbidden {
		t.Fatalf("CROSS-ORG MEDIA LEAK: expected 403 for org_beta, got %d", getBetaResp.StatusCode)
	}
}

func TestPhaseB_BackchannelLogoutSingleDeviceAndAccountAndIdempotency(t *testing.T) {
	env := newSSOTestEnv(t, config.AuthModeJWKSOnly, config.BrandSayreason, false)
	now := time.Now().Unix()

	mint := func(org, sub, dev string, ag int) ticketResponse {
		tok := env.signAdminJWT(t, "JWT", map[string]any{
			"iss":       env.issuer,
			"aud":       "assistant-relay",
			"sub":       sub,
			"org_id":    org,
			"device_id": dev,
			"auth_gen":  ag,
			"scope":     "assistant:host",
			"iat":       now,
			"exp":       now + 900,
		})
		r, out := env.exchangeSSO(t, "/v1/session", "host", tok, false)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("mint failed: %d", r.StatusCode)
		}
		return out
	}

	// Two devices for org_a/u_1 (dev_1, dev_2) and one device for org_b/u_1 (cross-org same sub!)
	tDev1 := mint("org_a", "u_1", "dev_1", 1)
	tDev2 := mint("org_a", "u_1", "dev_2", 1)
	tOrgB := mint("org_b", "u_1", "dev_b", 1)

	cDev1 := env.mustDialHost(t, "host_dev_1", tDev1.Ticket)
	defer cDev1.Close()
	_ = readJSONFrame(t, cDev1)

	cDev2 := env.mustDialHost(t, "host_dev_2", tDev2.Ticket)
	defer cDev2.Close()
	_ = readJSONFrame(t, cDev2)

	cOrgB := env.mustDialHost(t, "host_org_b", tOrgB.Ticket)
	defer cOrgB.Close()
	_ = readJSONFrame(t, cOrgB)

	// 1. Single-device back-channel logout (form-urlencoded, per OIDC spec) for dev_1
	devLogoutJWT := env.signAdminJWT(t, "logout+jwt", map[string]any{
		"iss":               env.issuer,
		"aud":               "assistant-relay",
		"sub":               "u_1",
		"org_id":            "org_a",
		"jti":               "jti_dev_1",
		"revoked_device_id": "dev_1",
		"events":            map[string]any{auth.BackchannelLogoutEvent: map[string]any{}},
		"iat":               now,
	})
	form := url.Values{"logout_token": {devLogoutJWT}}.Encode()
	req, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/auth/backchannel-logout", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("backchannel logout: %v", err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || out["mode"] != "device" || out["closedConnections"] != float64(1) {
		t.Fatalf("unexpected device logout response: status=%d body=%+v", resp.StatusCode, out)
	}

	// dev_1 must close with 4401 within <1s
	_ = cDev1.SetReadDeadline(time.Now().Add(time.Second))
	_, _, closeErr := cDev1.ReadMessage()
	var ce *websocket.CloseError
	if closeErr == nil || !websocket.IsCloseError(closeErr, hub.CloseCodeRevoked) {
		t.Fatalf("expected dev_1 closed with 4401, got %v (%T)", closeErr, ce)
	}

	// dev_2 and org_b must STILL be alive (ping -> pong)
	for name, conn := range map[string]*websocket.Conn{"dev_2": cDev2, "org_b": cOrgB} {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay/ping","ts":123}`))
		frame := readJSONFrame(t, conn)
		if frame["type"] != "relay/pong" {
			t.Fatalf("expected %s still alive, got %+v", name, frame)
		}
	}

	// 1b. Verify old dev_1 ticket is rejected on /v1/hosts (401), while a FRESH post-logout login on SAME dev_1 succeeds!
	oldHostsReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/hosts", nil)
	oldHostsReq.Header.Set("Authorization", "Bearer "+tDev1.Ticket)
	oldHostsResp, _ := http.DefaultClient.Do(oldHostsReq)
	_ = oldHostsResp.Body.Close()
	if oldHostsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old dev_1 ticket rejected 401, got %d", oldHostsResp.StatusCode)
	}
	freshDev1JWT := env.signAdminJWT(t, "JWT", map[string]any{
		"iss":       env.issuer,
		"aud":       "assistant-relay",
		"sub":       "u_1",
		"org_id":    "org_a",
		"device_id": "dev_1",
		"auth_gen":  1,
		"scope":     "assistant:host",
		"iat":       now + 2,
		"exp":       now + 900,
	})
	rRelogin, tRelogin := env.exchangeSSO(t, "/v1/session", "host", freshDev1JWT, false)
	if rRelogin.StatusCode != http.StatusOK || tRelogin.Ticket == "" {
		t.Fatalf("expected fresh post-logout re-login on dev_1 to succeed (no 6h lockout), got %d", rRelogin.StatusCode)
	}
	// Verify the freshly minted ticket (AuthIAT = now+2 > revokedAtSec = now) actually works on /v1/hosts and /v1/ws!
	freshHostsReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/hosts", nil)
	freshHostsReq.Header.Set("Authorization", "Bearer "+tRelogin.Ticket)
	freshHostsResp, _ := http.DefaultClient.Do(freshHostsReq)
	_ = freshHostsResp.Body.Close()
	if freshHostsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected fresh post-logout ticket to pass /v1/hosts (200), got %d", freshHostsResp.StatusCode)
	}
	cRelogin := env.mustDialHost(t, "host_dev_1_relogin", tRelogin.Ticket)
	defer cRelogin.Close()
	_ = readJSONFrame(t, cRelogin)

	// 1b-delayed. Delayed webhook test: pre-logout Admin JWT (iat = now-5) exchanged right before delayed logout (iat = now-2)
	// MUST still be kicked with 4401 and revoked despite Relay ticket IAT == now!
	preLogoutJWT := env.signAdminJWT(t, "JWT", map[string]any{
		"iss":       env.issuer,
		"aud":       "assistant-relay",
		"sub":       "u_delay",
		"org_id":    "org_a",
		"device_id": "dev_delay",
		"auth_gen":  1,
		"scope":     "assistant:host",
		"iat":       now - 5,
		"exp":       now + 900,
	})
	rDelay, tDelay := env.exchangeSSO(t, "/v1/session", "host", preLogoutJWT, false)
	if rDelay.StatusCode != http.StatusOK {
		t.Fatalf("pre-logout mint failed: %d", rDelay.StatusCode)
	}
	cDelay := env.mustDialHost(t, "host_delay_1", tDelay.Ticket)
	defer cDelay.Close()
	_ = readJSONFrame(t, cDelay)

	delayedLogoutJWT := env.signAdminJWT(t, "logout+jwt", map[string]any{
		"iss":               env.issuer,
		"aud":               "assistant-relay",
		"sub":               "u_delay",
		"org_id":            "org_a",
		"jti":               "jti_delay_1",
		"revoked_device_id": "dev_delay",
		"events":            map[string]any{auth.BackchannelLogoutEvent: map[string]any{}},
		"iat":               now - 2,
	})
	dBody, _ := json.Marshal(map[string]string{"logout_token": delayedLogoutJWT})
	dReq, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/auth/backchannel-logout", bytes.NewReader(dBody))
	dReq.Header.Set("Content-Type", "application/json")
	dResp, _ := http.DefaultClient.Do(dReq)
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK {
		t.Fatalf("delayed logout failed: %d", dResp.StatusCode)
	}
	_ = cDelay.SetReadDeadline(time.Now().Add(time.Second))
	_, _, delayCloseErr := cDelay.ReadMessage()
	if delayCloseErr == nil || !websocket.IsCloseError(delayCloseErr, hub.CloseCodeRevoked) {
		t.Fatalf("expected delayed-webhook pre-logout socket closed with 4401, got %v", delayCloseErr)
	}
	delayHostsReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/v1/hosts", nil)
	delayHostsReq.Header.Set("Authorization", "Bearer "+tDelay.Ticket)
	delayHostsResp, _ := http.DefaultClient.Do(delayHostsReq)
	_ = delayHostsResp.Body.Close()
	if delayHostsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected delayed-webhook pre-logout ticket revoked 401, got %d", delayHostsResp.StatusCode)
	}

	// 1c. Verify relay/reauth rejects device_id swap on a live connection!
	swapTicket, _, _, _ := env.signer.Sign(auth.TicketClaims{Sub: "u_1", Org: "org_a", Dev: "dev_other", Role: "host", AG: 1}, time.Hour)
	reauthFrame, _ := json.Marshal(map[string]any{"type": "relay/reauth", "ticket": swapTicket})
	// Test on a throwaway socket so cDev2 remains alive for step 2
	tSwapBase := mint("org_a", "u_swap", "dev_orig", 2)
	cSwap := env.mustDialHost(t, "host_swap_1", tSwapBase.Ticket)
	defer cSwap.Close()
	_ = readJSONFrame(t, cSwap)
	swapTicket2, _, _, _ := env.signer.Sign(auth.TicketClaims{Sub: "u_swap", Org: "org_a", Dev: "dev_spoof", Role: "host", AG: 2}, time.Hour)
	reauthFrame, _ = json.Marshal(map[string]any{"type": "relay/reauth", "ticket": swapTicket2})
	_ = cSwap.WriteMessage(websocket.TextMessage, reauthFrame)
	errResp := readJSONFrame(t, cSwap)
	if errResp["type"] != "relay/reauth_error" || errResp["code"] != "IDENTITY_MISMATCH" {
		t.Fatalf("expected device swap reauth rejected with IDENTITY_MISMATCH, got %+v", errResp)
	}

	// 2. Account-level back-channel logout (JSON) for org_a/u_1 with auth_gen=2 -> kicks dev_2, spares org_b!
	acctLogoutJWT := env.signAdminJWT(t, "logout+jwt", map[string]any{
		"iss":      env.issuer,
		"aud":      "assistant-relay",
		"sub":      "u_1",
		"org_id":   "org_a",
		"jti":      "jti_acct_2",
		"auth_gen": 2,
		"events":   map[string]any{auth.BackchannelLogoutEvent: map[string]any{}},
		"iat":      now,
	})
	jBody, _ := json.Marshal(map[string]string{"logout_token": acctLogoutJWT})
	req2, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/auth/backchannel-logout", bytes.NewReader(jBody))
	req2.Header.Set("Content-Type", "application/json")
	resp2, _ := http.DefaultClient.Do(req2)
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || out2["mode"] != "account" || out2["closedConnections"] != float64(2) {
		t.Fatalf("unexpected account logout response (expected cDev2 + cRelogin closed): status=%d body=%+v", resp2.StatusCode, out2)
	}
	_ = cDev2.SetReadDeadline(time.Now().Add(time.Second))
	_, _, closeErr2 := cDev2.ReadMessage()
	if closeErr2 == nil || !websocket.IsCloseError(closeErr2, hub.CloseCodeRevoked) {
		t.Fatalf("expected dev_2 closed with 4401, got %v", closeErr2)
	}
	// org_b still alive!
	_ = cOrgB.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay/ping","ts":456}`))
	if frame := readJSONFrame(t, cOrgB); frame["type"] != "relay/pong" {
		t.Fatalf("org_b should not be kicked by org_a logout, got %+v", frame)
	}

	// 3. Re-authenticate org_a/u_1 with auth_gen=2 succeeds, and replaying jti_acct_2 is an idempotent no-op!
	tFresh := mint("org_a", "u_1", "dev_2", 2)
	cFresh := env.mustDialHost(t, "host_dev_2_fresh", tFresh.Ticket)
	defer cFresh.Close()
	_ = readJSONFrame(t, cFresh)

	reqReplay, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/auth/backchannel-logout", bytes.NewReader(jBody))
	reqReplay.Header.Set("Content-Type", "application/json")
	respReplay, _ := http.DefaultClient.Do(reqReplay)
	var outReplay map[string]any
	_ = json.NewDecoder(respReplay.Body).Decode(&outReplay)
	_ = respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusOK || outReplay["idempotent"] != true {
		t.Fatalf("expected idempotent replay response, got %d %+v", respReplay.StatusCode, outReplay)
	}
	// 3b. Stale auth_gen=1 logout with a BRAND NEW jti must be an idempotent no-op (monotonicity!)
	staleLogoutJWT := env.signAdminJWT(t, "logout+jwt", map[string]any{
		"iss":      env.issuer,
		"aud":      "assistant-relay",
		"sub":      "u_1",
		"org_id":   "org_a",
		"jti":      "jti_stale_ag1",
		"auth_gen": 1,
		"events":   map[string]any{auth.BackchannelLogoutEvent: map[string]any{}},
		"iat":      now,
	})
	staleBody, _ := json.Marshal(map[string]string{"logout_token": staleLogoutJWT})
	reqStale, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/v1/auth/backchannel-logout", bytes.NewReader(staleBody))
	reqStale.Header.Set("Content-Type", "application/json")
	respStale, _ := http.DefaultClient.Do(reqStale)
	var outStale map[string]any
	_ = json.NewDecoder(respStale.Body).Decode(&outStale)
	_ = respStale.Body.Close()
	if respStale.StatusCode != http.StatusOK || outStale["idempotent"] != true || respStale.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected stale auth_gen logout idempotent + no-store, got %d cc=%q %+v", respStale.StatusCode, respStale.Header.Get("Cache-Control"), outStale)
	}
	_ = cFresh.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay/ping","ts":789}`))
	if frame := readJSONFrame(t, cFresh); frame["type"] != "relay/pong" {
		t.Fatalf("fresh session must survive logout replay, got %+v", frame)
	}
}

func getHostsStatus(t *testing.T, baseURL, ticket string) hub.StatusResponse {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/hosts: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/hosts status=%d", resp.StatusCode)
	}
	var out hub.StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /v1/hosts: %v", err)
	}
	return out
}
