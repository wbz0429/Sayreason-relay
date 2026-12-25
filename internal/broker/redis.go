package broker

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	redisHostKeyPrefix           = "relay:hosts:"
	redisNodeChanPrefix          = "relay:node:"
	redisBroadcastChannel        = "relay:broadcast"
	redisRevokeChannel           = "relay:revocations"
	redisSSOLogoutChannel        = "sso:logout"
	redisSSOPolicyChangedChannel = "sso:policy-changed"
	redisHostTTLSeconds          = 90
	redisHeartbeatPeriod         = 30 * time.Second
	redisCmdTimeout              = 5 * time.Second
	maxSafeBrokerInt64     int64 = (1 << 53) - 1
)

type redisConfig struct {
	addr     string
	username string
	password string
	db       int
	useTLS   bool
}

func parseRedisURL(raw string) (redisConfig, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return redisConfig{}, fmt.Errorf("parse REDIS_URL: %w", err)
	}
	var cfg redisConfig
	switch strings.ToLower(u.Scheme) {
	case "redis":
		cfg.useTLS = false
	case "rediss":
		cfg.useTLS = true
	default:
		return redisConfig{}, fmt.Errorf("unsupported REDIS_URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return redisConfig{}, errors.New("REDIS_URL missing host")
	}
	port := u.Port()
	if port == "" {
		port = "6379"
	}
	cfg.addr = net.JoinHostPort(host, port)
	if u.User != nil {
		cfg.username = u.User.Username()
		cfg.password, _ = u.User.Password()
	}
	if p := strings.TrimPrefix(u.Path, "/"); p != "" {
		db, err := strconv.Atoi(p)
		if err != nil || db < 0 {
			return redisConfig{}, fmt.Errorf("invalid REDIS_URL db %q", p)
		}
		cfg.db = db
	}
	return cfg, nil
}

// RedisBroker provides multi-instance host registry, cross-node frame routing,
// and revocation broadcast using a lightweight, zero-dependency RESP2 client.
type RedisBroker struct {
	nodeID string
	cfg    redisConfig

	cmdMu   sync.Mutex
	cmdConn net.Conn
	cmdR    *bufio.Reader
	cmdW    *bufio.Writer

	hostsMu    sync.RWMutex
	localHosts map[string]map[string]HostMeta // userID -> hostID -> meta (for TTL refresh)

	subMu   sync.Mutex
	subConn net.Conn

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewRedisBroker(nodeID, redisURL string) (*RedisBroker, error) {
	cfg, err := parseRedisURL(redisURL)
	if err != nil {
		return nil, err
	}
	if nodeID == "" {
		nodeID = "relay"
	}
	rb := &RedisBroker{
		nodeID:     nodeID,
		cfg:        cfg,
		localHosts: make(map[string]map[string]HostMeta),
		stopCh:     make(chan struct{}),
	}
	// Verify initial connectivity cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), redisCmdTimeout)
	defer cancel()
	if _, err := rb.do(ctx, "PING"); err != nil {
		return nil, fmt.Errorf("redis ping failed: %w", err)
	}
	return rb, nil
}

func (r *RedisBroker) NodeID() string {
	return r.nodeID
}

func (r *RedisBroker) RegisterHost(ctx context.Context, userID string, meta HostMeta) error {
	rec := HostRecord{
		UserID: userID,
		NodeID: r.nodeID,
		Meta:   meta.Clone(),
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	key := redisHostKeyPrefix + userID
	if _, err := r.do(ctx, "HSET", key, meta.HostID, string(payload)); err != nil {
		return err
	}
	if _, err := r.do(ctx, "EXPIRE", key, strconv.Itoa(redisHostTTLSeconds)); err != nil {
		return err
	}

	r.hostsMu.Lock()
	if r.localHosts[userID] == nil {
		r.localHosts[userID] = make(map[string]HostMeta)
	}
	r.localHosts[userID][meta.HostID] = meta.Clone()
	r.hostsMu.Unlock()
	return nil
}

func (r *RedisBroker) UpdateHost(ctx context.Context, userID string, meta HostMeta) error {
	return r.RegisterHost(ctx, userID, meta)
}

func (r *RedisBroker) UnregisterHost(ctx context.Context, userID, hostID string) error {
	r.hostsMu.Lock()
	if uh := r.localHosts[userID]; uh != nil {
		delete(uh, hostID)
		if len(uh) == 0 {
			delete(r.localHosts, userID)
		}
	}
	r.hostsMu.Unlock()

	key := redisHostKeyPrefix + userID
	// Only remove from Redis if still owned by this node to avoid clobbering a takeover on another node.
	existing, ok, err := r.GetHost(ctx, userID, hostID)
	if err != nil || !ok || existing.NodeID != r.nodeID {
		return err
	}
	_, err = r.do(ctx, "HDEL", key, hostID)
	return err
}

func (r *RedisBroker) ListHosts(ctx context.Context, userID string) ([]HostRecord, error) {
	val, err := r.do(ctx, "HGETALL", redisHostKeyPrefix+userID)
	if err != nil {
		return nil, err
	}
	arr, ok := val.([]any)
	if !ok || len(arr) == 0 {
		return []HostRecord{}, nil
	}
	out := make([]HostRecord, 0, len(arr)/2)
	for i := 0; i+1 < len(arr); i += 2 {
		raw, ok := arr[i+1].(string)
		if !ok || raw == "" {
			continue
		}
		var rec HostRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func (r *RedisBroker) GetHost(ctx context.Context, userID, hostID string) (*HostRecord, bool, error) {
	val, err := r.do(ctx, "HGET", redisHostKeyPrefix+userID, hostID)
	if err != nil {
		return nil, false, err
	}
	if val == nil {
		return nil, false, nil
	}
	raw, ok := val.(string)
	if !ok || raw == "" {
		return nil, false, nil
	}
	var rec HostRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, false, nil
	}
	return &rec, true, nil
}

func (r *RedisBroker) PublishToNode(ctx context.Context, targetNodeID string, ev RelayEvent) error {
	if targetNodeID == "" || targetNodeID == r.nodeID {
		return nil
	}
	ev.FromNode = r.nodeID
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = r.do(ctx, "PUBLISH", redisNodeChanPrefix+targetNodeID, string(b))
	return err
}

func (r *RedisBroker) PublishBroadcast(ctx context.Context, ev RelayEvent) error {
	ev.FromNode = r.nodeID
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = r.do(ctx, "PUBLISH", redisBroadcastChannel, string(b))
	return err
}

func (r *RedisBroker) PublishRevocation(ctx context.Context, ev RevocationEvent) error {
	ev.FromNode = r.nodeID
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = r.do(ctx, "PUBLISH", redisRevokeChannel, string(b))
	return err
}

func (r *RedisBroker) Subscribe(ctx context.Context, onEvent func(RelayEvent), onRevocation func(RevocationEvent)) error {
	// Establish initial subscription synchronously so callers know subscription is active before proceeding.
	conn, rd, err := r.dialAndSubscribe(ctx)
	if err != nil {
		return err
	}
	r.setSubConn(conn)

	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.subscribeLoop(ctx, conn, rd, onEvent, onRevocation)
	}()
	go func() {
		defer r.wg.Done()
		r.heartbeatLoop(ctx)
	}()
	return nil
}

func (r *RedisBroker) Close() error {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
	r.setSubConn(nil)
	r.cmdMu.Lock()
	if r.cmdConn != nil {
		_ = r.cmdConn.Close()
		r.cmdConn = nil
		r.cmdR = nil
		r.cmdW = nil
	}
	r.cmdMu.Unlock()
	r.wg.Wait()
	return nil
}

func (r *RedisBroker) setSubConn(c net.Conn) {
	r.subMu.Lock()
	old := r.subConn
	r.subConn = c
	r.subMu.Unlock()
	if old != nil && old != c {
		_ = old.Close()
	}
}

func (r *RedisBroker) dialAndSubscribe(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	conn, rd, wr, err := r.dialConn(ctx)
	if err != nil {
		return nil, nil, err
	}
	nodeChan := redisNodeChanPrefix + r.nodeID
	if err := writeRESPCommand(wr, "SUBSCRIBE", nodeChan, redisBroadcastChannel, redisRevokeChannel, redisSSOLogoutChannel, redisSSOPolicyChangedChannel); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if err := wr.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	// Read the 5 subscribe confirmations.
	_ = conn.SetReadDeadline(time.Now().Add(redisCmdTimeout))
	for i := 0; i < 5; i++ {
		if _, err := readRESPValue(rd); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn, rd, nil
}

func (r *RedisBroker) subscribeLoop(ctx context.Context, conn net.Conn, rd *bufio.Reader, onEvent func(RelayEvent), onRevocation func(RevocationEvent)) {
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	go func() {
		select {
		case <-ctx.Done():
			r.setSubConn(nil)
		case <-r.stopCh:
			r.setSubConn(nil)
		}
	}()

	for {
		if conn == nil {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			case <-time.After(500 * time.Millisecond):
			}
			var err error
			conn, rd, err = r.dialAndSubscribe(ctx)
			if err != nil {
				continue
			}
			r.setSubConn(conn)
		}

		val, err := readRESPValue(rd)
		if err != nil {
			_ = conn.Close()
			conn = nil
			rd = nil
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			default:
				continue
			}
		}

		arr, ok := val.([]any)
		if !ok || len(arr) < 3 {
			continue
		}
		kind, _ := arr[0].(string)
		if kind != "message" {
			continue
		}
		channel, _ := arr[1].(string)
		payload, _ := arr[2].(string)

		switch channel {
		case redisRevokeChannel, redisSSOLogoutChannel, redisSSOPolicyChangedChannel:
			if onRevocation == nil {
				continue
			}
			var raw struct {
				FromNode              string `json:"fromNode"`
				OrgID                 string `json:"orgId"`
				OrgIDSnake            string `json:"org_id"`
				UserID                string `json:"userId"`
				Sub                   string `json:"sub"`
				DeviceID              string `json:"deviceId"`
				RevokedDeviceID       string `json:"revoked_device_id"`
				RevokedDeviceCam      string `json:"revokedDeviceId"`
				MinAuthGeneration     *int   `json:"minAuthGeneration"`
				AuthGen               *int   `json:"auth_gen"`
				AuthGenerationCam     *int   `json:"authGeneration"`
				Product               string `json:"product"`
				RevokedProductVersion int    `json:"revokedProductVersion"`
				ProductVersion        int    `json:"product_version"`
				Version               int    `json:"version"`
				MinProductVersion     *int   `json:"minProductVersion"`
				RevokedAtSec          int64  `json:"revokedAtSec"`
				IAT                   int64  `json:"iat"`
				RevokedAtMs           int64  `json:"revokedAtMs"`
			}
			if err := json.Unmarshal([]byte(payload), &raw); err == nil {
				if raw.FromNode != "" && raw.FromNode == r.nodeID {
					continue
				}
				uid := strings.TrimSpace(raw.UserID)
				if uid == "" {
					uid = strings.TrimSpace(raw.Sub)
				}
				if uid == "" {
					continue
				}
				orgID := strings.TrimSpace(raw.OrgID)
				if orgID == "" {
					orgID = strings.TrimSpace(raw.OrgIDSnake)
				}
				revokedAtSec := raw.RevokedAtSec
				if revokedAtSec == 0 {
					revokedAtSec = raw.IAT
				}
				if revokedAtSec == 0 && raw.RevokedAtMs > 0 {
					revokedAtSec = raw.RevokedAtMs / 1000
				}

				product := strings.TrimSpace(raw.Product)
				if channel == redisSSOPolicyChangedChannel || product != "" {
					// Single-product revocation: ONLY accept Relay-owned products; ignore foreign products
					// (e.g. peerHub, knowledgeHub) so they never mutate into account-wide Relay logouts.
					if product != "personalAgent" && product != "remoteControl" {
						continue
					}
					revokedPV := raw.RevokedProductVersion
					if revokedPV == 0 {
						revokedPV = raw.ProductVersion
					}
					if revokedPV == 0 {
						revokedPV = raw.Version
					}
					if revokedPV < 1 || int64(revokedPV) >= maxSafeBrokerInt64 || revokedPV >= math.MaxInt {
						continue
					}
					minPV := raw.MinProductVersion
					if minPV == nil || *minPV != revokedPV+1 {
						v := revokedPV + 1
						minPV = &v
					}
					onRevocation(RevocationEvent{
						FromNode:              raw.FromNode,
						OrgID:                 orgID,
						UserID:                uid,
						Product:               product,
						RevokedProductVersion: revokedPV,
						MinProductVersion:     minPV,
						RevokedAtSec:          revokedAtSec,
						RevokedAtMs:           raw.RevokedAtMs,
					})
					continue
				}

				devID := strings.TrimSpace(raw.DeviceID)
				if devID == "" {
					devID = strings.TrimSpace(raw.RevokedDeviceID)
				}
				if devID == "" {
					devID = strings.TrimSpace(raw.RevokedDeviceCam)
				}
				minAG := raw.MinAuthGeneration
				if minAG == nil {
					minAG = raw.AuthGen
				}
				if minAG == nil {
					minAG = raw.AuthGenerationCam
				}
				// Single-device revocations must never be gated by auth_gen < minAG;
				// ignore non-positive auth_gen so auth_gen=0 can never silently no-op.
				if devID != "" || (minAG != nil && *minAG <= 0) {
					minAG = nil
				}
				onRevocation(RevocationEvent{
					FromNode:          raw.FromNode,
					OrgID:             orgID,
					UserID:            uid,
					DeviceID:          devID,
					MinAuthGeneration: minAG,
					RevokedAtSec:      revokedAtSec,
					RevokedAtMs:       raw.RevokedAtMs,
				})
			}
		case redisBroadcastChannel, redisNodeChanPrefix + r.nodeID:
			if onEvent == nil {
				continue
			}
			var ev RelayEvent
			if err := json.Unmarshal([]byte(payload), &ev); err == nil && ev.FromNode != r.nodeID {
				onEvent(ev)
			}
		}
	}
}

func (r *RedisBroker) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(redisHeartbeatPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-ticker.C:
			r.hostsMu.RLock()
			userIDs := make([]string, 0, len(r.localHosts))
			for uid := range r.localHosts {
				userIDs = append(userIDs, uid)
			}
			r.hostsMu.RUnlock()

			for _, uid := range userIDs {
				hbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = r.do(hbCtx, "EXPIRE", redisHostKeyPrefix+uid, strconv.Itoa(redisHostTTLSeconds))
				cancel()
			}
		}
	}
}

func (r *RedisBroker) do(ctx context.Context, args ...string) (any, error) {
	r.cmdMu.Lock()
	defer r.cmdMu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if r.cmdConn == nil {
			conn, rd, wr, err := r.dialConn(ctx)
			if err != nil {
				return nil, err
			}
			r.cmdConn = conn
			r.cmdR = rd
			r.cmdW = wr
		}
		deadline := time.Now().Add(redisCmdTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = r.cmdConn.SetDeadline(deadline)

		if err := writeRESPCommand(r.cmdW, args...); err != nil {
			lastErr = err
			r.resetCmdConnLocked()
			continue
		}
		if err := r.cmdW.Flush(); err != nil {
			lastErr = err
			r.resetCmdConnLocked()
			continue
		}
		val, err := readRESPValue(r.cmdR)
		if err != nil {
			var respErr *respError
			if errors.As(err, &respErr) {
				return nil, err
			}
			lastErr = err
			r.resetCmdConnLocked()
			continue
		}
		return val, nil
	}
	return nil, lastErr
}

func (r *RedisBroker) resetCmdConnLocked() {
	if r.cmdConn != nil {
		_ = r.cmdConn.Close()
		r.cmdConn = nil
		r.cmdR = nil
		r.cmdW = nil
	}
}

func (r *RedisBroker) dialConn(ctx context.Context) (net.Conn, *bufio.Reader, *bufio.Writer, error) {
	dialer := &net.Dialer{Timeout: redisCmdTimeout}
	var conn net.Conn
	var err error
	if r.cfg.useTLS {
		host, _, _ := net.SplitHostPort(r.cfg.addr)
		conn, err = (&tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}).DialContext(ctx, "tcp", r.cfg.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", r.cfg.addr)
	}
	if err != nil {
		return nil, nil, nil, err
	}

	rd := bufio.NewReaderSize(conn, 16*1024)
	wr := bufio.NewWriterSize(conn, 16*1024)
	_ = conn.SetDeadline(time.Now().Add(redisCmdTimeout))

	if r.cfg.password != "" {
		var authArgs []string
		if r.cfg.username != "" {
			authArgs = []string{"AUTH", r.cfg.username, r.cfg.password}
		} else {
			authArgs = []string{"AUTH", r.cfg.password}
		}
		if err := writeRESPCommand(wr, authArgs...); err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
		if err := wr.Flush(); err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
		if _, err := readRESPValue(rd); err != nil {
			_ = conn.Close()
			return nil, nil, nil, fmt.Errorf("redis AUTH failed: %w", err)
		}
	}

	if r.cfg.db > 0 {
		if err := writeRESPCommand(wr, "SELECT", strconv.Itoa(r.cfg.db)); err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
		if err := wr.Flush(); err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
		if _, err := readRESPValue(rd); err != nil {
			_ = conn.Close()
			return nil, nil, nil, fmt.Errorf("redis SELECT failed: %w", err)
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, rd, wr, nil
}

type respError struct {
	msg string
}

func (e *respError) Error() string {
	return "redis error: " + e.msg
}

func writeRESPCommand(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return err
		}
	}
	return nil
}

func readRESPValue(r *bufio.Reader) (any, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	if len(line) == 0 {
		return nil, errors.New("empty RESP line")
	}
	prefix := line[0]
	body := line[1:]
	switch prefix {
	case '+':
		return body, nil
	case '-':
		return nil, &respError{msg: body}
	case ':':
		return strconv.ParseInt(body, 10, 64)
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		items := make([]any, n)
		for i := 0; i < n; i++ {
			v, err := readRESPValue(r)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return items, nil
	default:
		return nil, fmt.Errorf("unexpected RESP prefix %q", prefix)
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}
