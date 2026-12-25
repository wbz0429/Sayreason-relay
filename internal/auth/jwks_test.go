package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testKeypair struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestKeypair(t *testing.T, kid string) testKeypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	return testKeypair{kid: kid, pub: pub, priv: priv}
}

func signTestJWT(t *testing.T, kp testKeypair, hdr map[string]any, claims map[string]any) string {
	t.Helper()
	if _, ok := hdr["alg"]; !ok {
		hdr["alg"] = "EdDSA"
	}
	if _, ok := hdr["kid"]; !ok && kp.kid != "" {
		hdr["kid"] = kp.kid
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal hdr: %v", err)
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig := ed25519.Sign(kp.priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newTestJWKSServer(t *testing.T, initial []testKeypair) (*httptest.Server, *atomic.Int32, func([]testKeypair)) {
	t.Helper()
	var mu sync.RWMutex
	keys := append([]testKeypair(nil), initial...)
	var fetches atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		mu.RLock()
		snapshot := append([]testKeypair(nil), keys...)
		mu.RUnlock()
		jwkList := make([]map[string]any, 0, len(snapshot))
		for _, kp := range snapshot {
			jwkList = append(jwkList, map[string]any{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": kp.kid,
				"use": "sig",
				"alg": "EdDSA",
				"x":   base64.RawURLEncoding.EncodeToString(kp.pub),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwkList})
	}))
	t.Cleanup(srv.Close)

	setKeys := func(next []testKeypair) {
		mu.Lock()
		keys = append([]testKeypair(nil), next...)
		mu.Unlock()
	}
	return srv, &fetches, setKeys
}

func TestJWKSVerifyServiceTokenAndRotation(t *testing.T) {
	kp1 := newTestKeypair(t, "k1")
	kp2 := newTestKeypair(t, "k2")
	jwksSrv, fetches, setKeys := newTestJWKSServer(t, []testKeypair{kp1})

	now := time.Unix(1800000000, 0)
	v, err := NewJWKSVerifier(JWKSVerifierOptions{
		JWKSURL:            jwksSrv.URL,
		Issuer:             "https://user.sayreason.ai/",
		Audience:           "assistant-relay",
		CacheTTL:           5 * time.Minute,
		MinRefreshInterval: 5 * time.Second,
		NowFunc:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	// 1. Valid host token with assistant:host scope
	tok := signTestJWT(t, kp1, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":          "https://user.sayreason.ai",
		"aud":          []string{"assistant-relay"},
		"sub":          "u_100",
		"org_id":       "org_sr",
		"employee_id":  "SR100",
		"name":         "Alice",
		"device_id":    "dev_a",
		"auth_gen":     4,
		"is_guest":     false,
		"scope":        "openid profile assistant:host",
		"entitlements": map[string]any{"personalAgent": true},
		"iat":          now.Unix(),
		"exp":          now.Add(15 * time.Minute).Unix(),
	})
	id, err := v.VerifyServiceToken(context.Background(), tok, "host", "")
	if err != nil {
		t.Fatalf("VerifyServiceToken host failed: %v", err)
	}
	if id.UserID != "u_100" || id.OrgID != "org_sr" || id.EmployeeID != "SR100" || id.DeviceID != "dev_a" || id.AuthGeneration != 4 {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", fetches.Load())
	}

	// 2. Host token with only assistant:host must be denied for mobile role
	if _, err := v.VerifyServiceToken(context.Background(), tok, "mobile", ""); !errors.Is(err, ErrJWTScopeDenied) {
		t.Fatalf("expected ErrJWTScopeDenied for mobile role, got %v", err)
	}

	// 3. relay:connect scope works for host and mobile; assistant:web works for clientKind=web
	webTok := signTestJWT(t, kp1, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_100",
		"org_id": "org_sr",
		"scope":  "assistant:web",
		"exp":    now.Add(10 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), webTok, "mobile", "web"); err != nil {
		t.Fatalf("expected assistant:web to succeed for web clientKind: %v", err)
	}
	if _, err := v.VerifyServiceToken(context.Background(), webTok, "mobile", "mobile"); !errors.Is(err, ErrJWTScopeDenied) {
		t.Fatalf("expected assistant:web to be denied for mobile clientKind, got %v", err)
	}

	// 4. Key rotation: switch JWKS to k2, advance past minRefreshInterval -> auto refresh succeeds
	setKeys([]testKeypair{kp2})
	now = now.Add(10 * time.Second)
	tok2 := signTestJWT(t, kp2, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_200",
		"org_id": "org_sr",
		"scope":  "relay:connect",
		"exp":    now.Add(10 * time.Minute).Unix(),
	})
	id2, err := v.VerifyServiceToken(context.Background(), tok2, "host", "")
	if err != nil || id2.UserID != "u_200" {
		t.Fatalf("expected key rotation refresh to verify k2, got id=%+v err=%v", id2, err)
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation, got %d", fetches.Load())
	}
}

func TestJWKSVerifySecurityRejections(t *testing.T) {
	kp := newTestKeypair(t, "k1")
	jwksSrv, _, _ := newTestJWKSServer(t, []testKeypair{kp})
	now := time.Unix(1800000000, 0)

	v, err := NewJWKSVerifier(JWKSVerifierOptions{
		JWKSURL:  jwksSrv.URL,
		Issuer:   "https://user.sayreason.ai",
		Audience: "assistant-relay",
		NowFunc:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	// Guest forbidden
	guestTok := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":      "https://user.sayreason.ai",
		"aud":      "assistant-relay",
		"sub":      "u_g",
		"org_id":   "org_1",
		"is_guest": true,
		"scope":    "assistant:host",
		"exp":      now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), guestTok, "host", ""); !errors.Is(err, ErrAssistantRelayForbidden) {
		t.Fatalf("expected ErrAssistantRelayForbidden for guest, got %v", err)
	}

	// Entitlement personalAgent=false forbidden
	entTok := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":          "https://user.sayreason.ai",
		"aud":          "assistant-relay",
		"sub":          "u_no_pa",
		"org_id":       "org_1",
		"scope":        "assistant:host",
		"entitlements": map[string]any{"personalAgent": false},
		"exp":          now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), entTok, "host", ""); !errors.Is(err, ErrAssistantRelayForbidden) {
		t.Fatalf("expected ErrAssistantRelayForbidden when personalAgent=false, got %v", err)
	}

	// Missing org_id rejected
	noOrgTok := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":   "https://user.sayreason.ai",
		"aud":   "assistant-relay",
		"sub":   "u_1",
		"scope": "assistant:host",
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), noOrgTok, "host", ""); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected ErrJWTInvalid when org_id missing, got %v", err)
	}

	// Logout token with scope MUST be rejected both as service token AND as logout token
	logoutWithScope := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"org_id": "org_1",
		"jti":    "logout_jti_scope",
		"scope":  "assistant:host",
		"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
		"iat":    now.Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), logoutWithScope, "host", ""); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected logout token rejected as service token, got %v", err)
	}
	if _, err := v.VerifyLogoutToken(context.Background(), logoutWithScope); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected logout token with scope rejected, got %v", err)
	}

	// Entitlements claim missing personalAgent MUST fail closed (403)
	entMissingPA := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":          "https://user.sayreason.ai",
		"aud":          "assistant-relay",
		"sub":          "u_ent_miss",
		"org_id":       "org_1",
		"scope":        "assistant:host",
		"entitlements": map[string]any{"directChat": true},
		"exp":          now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), entMissingPA, "host", ""); !errors.Is(err, ErrAssistantRelayForbidden) {
		t.Fatalf("expected missing personalAgent entitlement rejected 403, got %v", err)
	}

	// Valid logout token verification (no scope, mandatory org_id, auth_gen >= 1)
	logoutTok := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
		"iss":      "https://user.sayreason.ai",
		"aud":      "assistant-relay",
		"sub":      "u_1",
		"org_id":   "org_1",
		"jti":      "logout_jti_1",
		"auth_gen": 2,
		"events":   map[string]any{BackchannelLogoutEvent: map[string]any{}},
		"iat":      now.Unix(),
		"exp":      now.Add(5 * time.Minute).Unix(),
	})
	lc, err := v.VerifyLogoutToken(context.Background(), logoutTok)
	if err != nil || lc.Sub != "u_1" || lc.OrgID != "org_1" || lc.JTI != "logout_jti_1" || lc.AuthGen == nil || *lc.AuthGen != 2 {
		t.Fatalf("expected valid logout token, got %+v err=%v", lc, err)
	}

	// Logout token missing org_id or auth_gen == 0 MUST be rejected
	noOrgLogout := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"jti":    "logout_no_org",
		"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
		"iat":    now.Unix(),
	})
	if _, err := v.VerifyLogoutToken(context.Background(), noOrgLogout); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected logout token missing org_id rejected, got %v", err)
	}
	zeroAGLogout := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
		"iss":      "https://user.sayreason.ai",
		"aud":      "assistant-relay",
		"sub":      "u_1",
		"org_id":   "org_1",
		"jti":      "logout_ag0",
		"auth_gen": 0,
		"events":   map[string]any{BackchannelLogoutEvent: map[string]any{}},
		"iat":      now.Unix(),
	})
	if _, err := v.VerifyLogoutToken(context.Background(), zeroAGLogout); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected logout token with auth_gen=0 rejected, got %v", err)
	}

	// Logout token with nonce MUST be rejected per OIDC Back-Channel Logout 1.0
	badLogout := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"org_id": "org_1",
		"jti":    "logout_jti_2",
		"nonce":  "forbidden-nonce",
		"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
		"iat":    now.Unix(),
	})
	if _, err := v.VerifyLogoutToken(context.Background(), badLogout); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected logout token with nonce rejected, got %v", err)
	}
}

func TestJWKSKnownKidBadSigDoesNotRefresh(t *testing.T) {
	kp := newTestKeypair(t, "k1")
	other := newTestKeypair(t, "k1") // same kid, wrong private key
	jwksSrv, fetches, _ := newTestJWKSServer(t, []testKeypair{kp})
	now := time.Unix(1800000000, 0)

	v, err := NewJWKSVerifier(JWKSVerifierOptions{
		JWKSURL:            jwksSrv.URL,
		Issuer:             "https://user.sayreason.ai",
		Audience:           "assistant-relay",
		MinRefreshInterval: 1 * time.Second,
		NowFunc:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	// Warm cache
	valid := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"org_id": "org_1",
		"scope":  "assistant:host",
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), valid, "host", ""); err != nil {
		t.Fatalf("warm verify failed: %v", err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", fetches.Load())
	}

	// Advance past cooldown and send forged sig with KNOWN kid "k1" -> must NOT trigger refresh!
	now = now.Add(30 * time.Second)
	forged := signTestJWT(t, other, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":    "https://user.sayreason.ai",
		"aud":    "assistant-relay",
		"sub":    "u_1",
		"org_id": "org_1",
		"scope":  "assistant:host",
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyServiceToken(context.Background(), forged, "host", ""); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected forged token rejected, got %v", err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("forged signature on known kid must not trigger JWKS refresh, got %d fetches", fetches.Load())
	}
}

func TestJWKSPolicyChangedAndProductVersion(t *testing.T) {
	kp := newTestKeypair(t, "k1")
	jwksSrv, _, _ := newTestJWKSServer(t, []testKeypair{kp})
	now := time.Unix(1800000000, 0)
	issuer := "https://user.sayreason.ai"
	policyEvent := PolicyChangedEvent(issuer)

	v, err := NewJWKSVerifier(JWKSVerifierOptions{
		JWKSURL:  jwksSrv.URL,
		Issuer:   issuer + "/",
		Audience: "assistant-relay",
		NowFunc:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	// 1. Service JWT with valid product_version + remote_control_version succeeds and extracts both.
	svcTok := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":                    issuer,
		"aud":                    "assistant-relay",
		"sub":                    "u_1",
		"org_id":                 "org_1",
		"auth_gen":               1,
		"product_version":        3,
		"remote_control_version": 4,
		"scope":                  "assistant:host",
		"entitlements":           map[string]any{"personalAgent": true, "remoteControl": true},
		"iat":                    now.Unix(),
		"exp":                    now.Add(10 * time.Minute).Unix(),
	})
	id, err := v.VerifyServiceToken(context.Background(), svcTok, "host", "")
	if err != nil || id.ProductVersion != 3 || id.RemoteControlVersion != 4 || !id.HasRemoteControl {
		t.Fatalf("expected ProductVersion=3 RemoteControlVersion=4 HasRemoteControl=true, got id=%+v err=%v", id, err)
	}

	// Service JWT with entitlements.remoteControl=false marks HasRemoteControl=false.
	paOnlyTok := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
		"iss":             issuer,
		"aud":             "assistant-relay",
		"sub":             "u_1",
		"org_id":          "org_1",
		"auth_gen":        1,
		"product_version": 2,
		"scope":           "assistant:host",
		"entitlements":    map[string]any{"personalAgent": true, "remoteControl": false},
		"iat":             now.Unix(),
		"exp":             now.Add(10 * time.Minute).Unix(),
	})
	idPAOnly, err := v.VerifyServiceToken(context.Background(), paOnlyTok, "host", "")
	if err != nil || idPAOnly.ProductVersion != 2 || idPAOnly.HasRemoteControl {
		t.Fatalf("expected HasRemoteControl=false for PA-only JWT, got id=%+v err=%v", idPAOnly, err)
	}

	// Invalid or unsafe product_version / remote_control_version on service JWT rejected.
	for _, badPV := range []any{-1, 1.5, "3", float64(1e20)} {
		badSvc := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
			"iss":             issuer,
			"aud":             "assistant-relay",
			"sub":             "u_1",
			"org_id":          "org_1",
			"product_version": badPV,
			"scope":           "assistant:host",
			"exp":             now.Add(10 * time.Minute).Unix(),
		})
		if _, err := v.VerifyServiceToken(context.Background(), badSvc, "host", ""); !errors.Is(err, ErrJWTInvalid) {
			t.Fatalf("expected invalid product_version %v rejected, got %v", badPV, err)
		}
		badRCV := signTestJWT(t, kp, map[string]any{"typ": "JWT"}, map[string]any{
			"iss":                    issuer,
			"aud":                    "assistant-relay",
			"sub":                    "u_1",
			"org_id":                 "org_1",
			"remote_control_version": badPV,
			"scope":                  "assistant:host",
			"exp":                    now.Add(10 * time.Minute).Unix(),
		})
		if _, err := v.VerifyServiceToken(context.Background(), badRCV, "host", ""); !errors.Is(err, ErrJWTInvalid) {
			t.Fatalf("expected invalid remote_control_version %v rejected, got %v", badPV, err)
		}
	}

	// 2. Valid policy-changed tokens for personalAgent and remoteControl.
	for _, product := range []string{ProductPersonalAgent, ProductRemoteControl} {
		tok := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, map[string]any{
			"iss":             issuer,
			"aud":             "assistant-relay",
			"sub":             "u_1",
			"org_id":          "org_1",
			"jti":             "revoke_" + product,
			"product":         product,
			"product_version": 2,
			"events":          map[string]any{policyEvent: map[string]any{}},
			"iat":             now.Unix(),
			"exp":             now.Add(2 * time.Minute).Unix(),
		})
		lc, err := v.VerifyLogoutToken(context.Background(), tok)
		if err != nil {
			t.Fatalf("expected valid policy-changed token for %s, got %v", product, err)
		}
		if lc.Kind != LogoutKindProduct || lc.Product != product || lc.ProductVersion == nil || *lc.ProductVersion != 2 {
			t.Fatalf("unexpected policy-changed claims for %s: %+v", product, lc)
		}
		// Must never be accepted as a Service JWT.
		if _, err := v.VerifyServiceToken(context.Background(), tok, "host", ""); !errors.Is(err, ErrJWTInvalid) {
			t.Fatalf("expected policy-changed token rejected as service JWT, got %v", err)
		}
	}

	// 3. Invalid policy-changed / ambiguous / foreign-product tokens MUST be rejected.
	invalidCases := []struct {
		name   string
		claims map[string]any
	}{
		{
			name: "dual events",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j1", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2,
				"events": map[string]any{BackchannelLogoutEvent: map[string]any{}, policyEvent: map[string]any{}},
			},
		},
		{
			name: "foreign product peerHub",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j2", "iat": now.Unix(),
				"product": "peerHub", "product_version": 2,
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "zero product_version",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j3", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 0,
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "fractional product_version",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j4", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2.5,
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "forbidden auth_gen on policy-changed",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j5", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2, "auth_gen": 3,
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "forbidden revoked_device_id on policy-changed",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j6", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2, "revoked_device_id": "dev_1",
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "forbidden product on standard backchannel-logout",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j7", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2,
				"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
			},
		},
		{
			name: "wrong issuer in policy-changed event key",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j8", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": 2,
				"events": map[string]any{"https://evil.example/events/policy-changed": map[string]any{}},
			},
		},
		{
			name: "extra unknown event key alongside valid backchannel-logout",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j9", "iat": now.Unix(),
				"events": map[string]any{
					BackchannelLogoutEvent:                      map[string]any{},
					"https://evil.example/events/policy-changed": map[string]any{},
				},
			},
		},
		{
			name: "overflow product_version >= maxSafeInt64",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j10", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": float64(1e20),
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
		{
			name: "maxSafeInt64 boundary product_version",
			claims: map[string]any{
				"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j11", "iat": now.Unix(),
				"product": ProductPersonalAgent, "product_version": maxSafeInt64,
				"events": map[string]any{policyEvent: map[string]any{}},
			},
		},
	}
	for _, tc := range invalidCases {
		tok := signTestJWT(t, kp, map[string]any{"typ": "logout+jwt"}, tc.claims)
		if _, err := v.VerifyLogoutToken(context.Background(), tok); !errors.Is(err, ErrJWTInvalid) {
			t.Fatalf("case %q: expected ErrJWTInvalid, got %v", tc.name, err)
		}
	}

	// Empty header typ MUST be rejected on logout / policy-changed tokens.
	emptyTypTok := signTestJWT(t, kp, map[string]any{}, map[string]any{
		"iss": issuer, "aud": "assistant-relay", "sub": "u_1", "org_id": "org_1", "jti": "j_notyp", "iat": now.Unix(),
		"product": ProductPersonalAgent, "product_version": 2,
		"events": map[string]any{policyEvent: map[string]any{}},
	})
	if _, err := v.VerifyLogoutToken(context.Background(), emptyTypTok); !errors.Is(err, ErrJWTInvalid) {
		t.Fatalf("expected empty typ logout token rejected, got %v", err)
	}
}
