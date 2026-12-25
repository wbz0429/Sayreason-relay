package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	TicketAlg          = "EdDSA"
	TicketTyp          = "dfcode-relay+jwt"
	SayreasonTicketTyp = "sayreason-relay+jwt"
)

var (
	ErrTokenMalformed = errors.New("token malformed")
	ErrTokenInvalid   = errors.New("token signature or claims invalid")
	ErrTokenExpired   = errors.New("token expired")
)

type TicketClaims struct {
	Sub        string `json:"sub"`
	Emp        string `json:"emp"`
	Org        string `json:"org"`
	Dev        string `json:"dev,omitempty"`
	Role       string `json:"role"`
	AG         int    `json:"ag"`
	PV         int    `json:"pv,omitempty"`
	RCV        int    `json:"rcv,omitempty"`
	NoRC       bool   `json:"norc,omitempty"`
	Name       string `json:"name,omitempty"`
	IAT        int64  `json:"iat"`
	AuthIAT    int64  `json:"aiat,omitempty"`
	EXP        int64  `json:"exp"`
	GraceUntil int64  `json:"gu,omitempty"`
	JTI        string `json:"jti"`
}

// HasRemoteControl reports whether this ticket carries remoteControl privileges.
// Pre-upgrade tickets omitting `norc` default to true so they fail safe on remoteControl revocation.
func (c *TicketClaims) HasRemoteControl() bool {
	return c != nil && !c.NoRC
}

// EffectiveAuthIAT returns the upstream IdP authentication timestamp (Admin JWT iat)
// when present, falling back to the Relay ticket's own IAT for legacy Phase A tickets.
func (c *TicketClaims) EffectiveAuthIAT() int64 {
	if c == nil {
		return 0
	}
	if c.AuthIAT > 0 {
		return c.AuthIAT
	}
	return c.IAT
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type SignerOptions struct {
	Brand         string
	SeedHex       string
	SeedFile      string
	PrevPubKeys   []string
	ShardSecret   string
	NowFunc       func() time.Time
	RandFloatFunc func() float64
}

type Signer struct {
	ticketTyp     string
	priv          ed25519.PrivateKey
	pub           ed25519.PublicKey
	kid           string
	pubKeys       map[string]ed25519.PublicKey
	allPubKeys    []ed25519.PublicKey
	shardSecret   []byte
	ephemeral     bool
	nowFunc       func() time.Time
	randFloatFunc func() float64
}

func NewSigner(opts SignerOptions) (*Signer, error) {
	seedHex := strings.TrimSpace(opts.SeedHex)
	if seedHex == "" && strings.TrimSpace(opts.SeedFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(opts.SeedFile))
		if err != nil {
			return nil, fmt.Errorf("read RELAY_ED25519_SEED_FILE: %w", err)
		}
		seedHex = strings.TrimSpace(string(raw))
	}

	var priv ed25519.PrivateKey
	ephemeral := false
	if seedHex != "" {
		seed, err := hex.DecodeString(seedHex)
		if err != nil {
			return nil, fmt.Errorf("decode ed25519 seed hex: %w", err)
		}
		switch len(seed) {
		case ed25519.SeedSize:
			priv = ed25519.NewKeyFromSeed(seed)
		case ed25519.PrivateKeySize:
			priv = ed25519.PrivateKey(seed)
		default:
			return nil, fmt.Errorf("ed25519 seed must be %d bytes (64 hex chars), got %d bytes", ed25519.SeedSize, len(seed))
		}
	} else {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral ed25519 key: %w", err)
		}
		priv = generated
		ephemeral = true
	}

	pub := priv.Public().(ed25519.PublicKey)
	kid := keyID(pub)
	pubKeys := map[string]ed25519.PublicKey{kid: pub}
	allPubKeys := []ed25519.PublicKey{pub}

	for _, rawHex := range opts.PrevPubKeys {
		rawHex = strings.TrimSpace(rawHex)
		if rawHex == "" {
			continue
		}
		b, err := hex.DecodeString(rawHex)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid previous ed25519 public key hex")
		}
		pk := ed25519.PublicKey(b)
		pkid := keyID(pk)
		if _, exists := pubKeys[pkid]; !exists {
			pubKeys[pkid] = pk
			allPubKeys = append(allPubKeys, pk)
		}
	}

	var shardSecret []byte
	if s := strings.TrimSpace(opts.ShardSecret); s != "" {
		shardSecret = []byte(s)
	} else {
		h := sha256.New()
		h.Write([]byte("dfcode-relay-shard-v1:"))
		h.Write(pub)
		shardSecret = h.Sum(nil)
	}

	nowFunc := opts.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	randFloat := opts.RandFloatFunc
	if randFloat == nil {
		randFloat = cryptoRandFloat64
	}

	ticketTyp := TicketTyp
	if strings.EqualFold(strings.TrimSpace(opts.Brand), "sayreason") {
		ticketTyp = SayreasonTicketTyp
	}
	return &Signer{
		ticketTyp:     ticketTyp,
		priv:          priv,
		pub:           pub,
		kid:           kid,
		pubKeys:       pubKeys,
		allPubKeys:    allPubKeys,
		shardSecret:   shardSecret,
		ephemeral:     ephemeral,
		nowFunc:       nowFunc,
		randFloatFunc: randFloat,
	}, nil
}

func (s *Signer) Ephemeral() bool {
	return s.ephemeral
}

func (s *Signer) PublicKeyHex() string {
	return hex.EncodeToString(s.pub)
}

func (s *Signer) KeyID() string {
	return s.kid
}

func (s *Signer) Now() time.Time {
	return s.nowFunc()
}

// ShardKey returns the first 8 lowercase hex characters of HMAC-SHA256(shardSecret, scope).
func (s *Signer) ShardKey(userID string) string {
	mac := hmac.New(sha256.New, s.shardSecret)
	mac.Write([]byte(userID))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:4])
}

// ShardKeyForScope returns a tenant-scoped shard key while preserving exact legacy output when orgID is empty.
func (s *Signer) ShardKeyForScope(orgID, userID string) string {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return s.ShardKey(userID)
	}
	return s.ShardKey(orgID + "\x00" + userID)
}

// IsRelayTicket checks whether the unverified JWT header declares a Relay-issued edge ticket.
func IsRelayTicket(token string) bool {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return false
	}
	return hdr.Alg == TicketAlg && (hdr.Typ == TicketTyp || hdr.Typ == SayreasonTicketTyp)
}

// ComputeRenewAfter returns nowMs + int64(ttlMs * (0.45 + rand(0..0.20))).
func (s *Signer) ComputeRenewAfter(nowMs, expiresAtMs int64) int64 {
	ttlMs := expiresAtMs - nowMs
	if ttlMs <= 0 {
		return nowMs
	}
	r := s.randFloatFunc()
	if r < 0 {
		r = 0
	}
	if r > 1 {
		r = 1
	}
	ratio := 0.45 + r*0.20
	return nowMs + int64(float64(ttlMs)*ratio)
}

// Sign mints a new Ed25519 JWT relay ticket and returns the signed token, expiresAt (epoch ms), and renewAfter (epoch ms).
func (s *Signer) Sign(claims TicketClaims, ttl time.Duration) (token string, expiresAtMs int64, renewAfterMs int64, err error) {
	if strings.TrimSpace(claims.Sub) == "" {
		return "", 0, 0, errors.New("claims.sub is required")
	}
	if claims.Role != "host" && claims.Role != "mobile" {
		return "", 0, 0, errors.New("claims.role must be host or mobile")
	}
	if ttl <= 0 {
		return "", 0, 0, errors.New("ttl must be positive")
	}

	now := s.nowFunc().UTC()
	exp := now.Add(ttl)
	claims.IAT = now.Unix()
	claims.EXP = exp.Unix()
	if claims.EXP <= claims.IAT {
		claims.EXP = claims.IAT + 1
	}
	if claims.JTI == "" {
		claims.JTI = randomHex(12)
	}

	typ := s.ticketTyp
	if typ == "" {
		typ = TicketTyp
	}
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: TicketAlg,
		Typ: typ,
		Kid: s.kid,
	})
	if err != nil {
		return "", 0, 0, err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", 0, 0, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(s.priv, []byte(signingInput))
	token = signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	nowMs := now.UnixMilli()
	expiresAtMs = claims.EXP * 1000
	renewAfterMs = s.ComputeRenewAfter(nowMs, expiresAtMs)
	return token, expiresAtMs, renewAfterMs, nil
}

// Verify verifies an Ed25519 relay ticket strictly (expired tokens are rejected with ErrTokenExpired).
func (s *Signer) Verify(token string) (*TicketClaims, error) {
	return s.VerifyWithGrace(token, 0)
}

// VerifyWithGrace verifies an Ed25519 relay ticket allowing up to maxGrace past exp.
func (s *Signer) VerifyWithGrace(token string, maxGrace time.Duration) (*TicketClaims, error) {
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrTokenMalformed
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, ErrTokenMalformed
	}
	if hdr.Alg != TicketAlg || (hdr.Typ != TicketTyp && hdr.Typ != SayreasonTicketTyp) {
		return nil, ErrTokenInvalid
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrTokenInvalid
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified := false
	if hdr.Kid != "" {
		if pk, ok := s.pubKeys[hdr.Kid]; ok {
			verified = ed25519.Verify(pk, signingInput, sig)
		}
	}
	if !verified {
		for _, pk := range s.allPubKeys {
			if ed25519.Verify(pk, signingInput, sig) {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, ErrTokenInvalid
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var claims TicketClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, ErrTokenMalformed
	}
	if strings.TrimSpace(claims.Sub) == "" || (claims.Role != "host" && claims.Role != "mobile") || claims.EXP <= 0 {
		return nil, ErrTokenInvalid
	}

	nowSec := s.nowFunc().Unix()
	graceSec := int64(maxGrace / time.Second)
	if graceSec < 0 {
		graceSec = 0
	}
	if nowSec > claims.EXP+graceSec {
		return nil, ErrTokenExpired
	}

	return &claims, nil
}

func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:4])
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cryptoRandFloat64() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// Use top 53 bits for uniform [0.0, 1.0)
	v := binary.BigEndian.Uint64(b[:]) >> 11
	return float64(v) / float64(uint64(1)<<53)
}
