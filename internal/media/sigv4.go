package media

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrMediaUnconfigured = errors.New("media offload not configured")
	ErrMediaTooLarge     = errors.New("media size exceeds maximum limit")
	ErrInvalidParams     = errors.New("invalid media parameters")
	ErrKeyForbidden      = errors.New("media key forbidden for current user")
)

var (
	safeUserIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	safeExtRe    = regexp.MustCompile(`^\.[A-Za-z0-9]{1,12}$`)
)

type PresignerOptions struct {
	Endpoint       string
	PublicEndpoint string // optional external URL override for returned presigned URL
	Bucket         string
	Region         string
	AccessKey      string
	SecretKey      string
	ForcePathStyle bool
	MaxBytes       int64
	PresignTTL     time.Duration
	NowFunc        func() time.Time
}

type Presigner struct {
	endpoint       *url.URL
	bucket         string
	region         string
	accessKey      string
	secretKey      string
	forcePathStyle bool
	maxBytes       int64
	presignTTL     time.Duration
	nowFunc        func() time.Time
}

type PresignPutRequest struct {
	ContentType string `json:"contentType"`
	SizeBytes   int64  `json:"sizeBytes"`
	Filename    string `json:"filename,omitempty"`
}

type PresignPutResponse struct {
	Key       string            `json:"key"`
	URL       string            `json:"url"`
	Method    string            `json:"method"`
	Headers   map[string]string `json:"headers"`
	ExpiresAt int64             `json:"expiresAt"`
	MaxBytes  int64             `json:"maxBytes"`
}

type PresignGetResponse struct {
	Key       string `json:"key"`
	URL       string `json:"url"`
	Method    string `json:"method"`
	ExpiresAt int64  `json:"expiresAt"`
}

func NewPresigner(opts PresignerOptions) (*Presigner, error) {
	ep := strings.TrimSpace(opts.PublicEndpoint)
	if ep == "" {
		ep = strings.TrimSpace(opts.Endpoint)
	}
	if ep == "" || strings.TrimSpace(opts.Bucket) == "" || strings.TrimSpace(opts.AccessKey) == "" || strings.TrimSpace(opts.SecretKey) == "" {
		return nil, ErrMediaUnconfigured
	}
	parsed, err := url.Parse(ep)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid media endpoint %q", ep)
	}
	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = "us-east-1"
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 20 * 1024 * 1024
	}
	ttl := opts.PresignTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	nowFunc := opts.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}

	return &Presigner{
		endpoint:       parsed,
		bucket:         strings.TrimSpace(opts.Bucket),
		region:         region,
		accessKey:      strings.TrimSpace(opts.AccessKey),
		secretKey:      strings.TrimSpace(opts.SecretKey),
		forcePathStyle: opts.ForcePathStyle,
		maxBytes:       maxBytes,
		presignTTL:     ttl,
		nowFunc:        nowFunc,
	}, nil
}

func (p *Presigner) MaxBytes() int64 {
	return p.maxBytes
}

func (p *Presigner) PresignPut(userID string, req PresignPutRequest) (*PresignPutResponse, error) {
	return p.PresignPutForScope("", userID, req)
}

func (p *Presigner) PresignPutForScope(orgID, userID string, req PresignPutRequest) (*PresignPutResponse, error) {
	prefix, err := scopeKeyPrefix(orgID, userID)
	if err != nil {
		return nil, err
	}
	if req.SizeBytes <= 0 {
		return nil, fmt.Errorf("%w: sizeBytes must be > 0", ErrInvalidParams)
	}
	if req.SizeBytes > p.maxBytes {
		return nil, ErrMediaTooLarge
	}

	contentType := strings.TrimSpace(req.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if len(contentType) > 128 || strings.ContainsAny(contentType, "\r\n\x00") {
		return nil, fmt.Errorf("%w: invalid contentType", ErrInvalidParams)
	}

	now := p.nowFunc().UTC()
	ext := sanitizeExt(req.Filename)
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	key := fmt.Sprintf("%s%s/%s%s", prefix, now.Format("20060102"), hex.EncodeToString(idBytes[:]), ext)

	headers := map[string]string{
		"content-type": contentType,
	}
	signedURL, err := p.presign(http.MethodPut, key, headers, now)
	if err != nil {
		return nil, err
	}

	return &PresignPutResponse{
		Key:    key,
		URL:    signedURL,
		Method: http.MethodPut,
		Headers: map[string]string{
			"Content-Type": contentType,
		},
		ExpiresAt: now.Add(p.presignTTL).UnixMilli(),
		MaxBytes:  p.maxBytes,
	}, nil
}

func (p *Presigner) PresignGet(userID, key string) (*PresignGetResponse, error) {
	return p.PresignGetForScope("", userID, key)
}

func (p *Presigner) PresignGetForScope(orgID, userID, key string) (*PresignGetResponse, error) {
	prefix, err := scopeKeyPrefix(orgID, userID)
	if err != nil {
		return nil, err
	}
	key = strings.TrimSpace(key)
	if !validateUserKey(prefix, key) {
		return nil, ErrKeyForbidden
	}

	now := p.nowFunc().UTC()
	signedURL, err := p.presign(http.MethodGet, key, nil, now)
	if err != nil {
		return nil, err
	}

	return &PresignGetResponse{
		Key:       key,
		URL:       signedURL,
		Method:    http.MethodGet,
		ExpiresAt: now.Add(p.presignTTL).UnixMilli(),
	}, nil
}

func scopeKeyPrefix(orgID, userID string) (string, error) {
	uid := strings.TrimSpace(userID)
	if uid == "." || !safeUserIDRe.MatchString(uid) || strings.Contains(uid, "..") {
		return "", ErrKeyForbidden
	}
	oid := strings.TrimSpace(orgID)
	if oid == "" {
		return "users/" + uid + "/", nil
	}
	if oid == "." || !safeUserIDRe.MatchString(oid) || strings.Contains(oid, "..") {
		return "", ErrKeyForbidden
	}
	return "orgs/" + oid + "/users/" + uid + "/", nil
}

func validateUserKey(prefix, key string) bool {
	if key == "" || len(key) > 512 {
		return false
	}
	if !strings.HasPrefix(key, prefix) {
		return false
	}
	if len(key) == len(prefix) {
		return false
	}
	if strings.ContainsAny(key, "\\\r\n\x00?#") {
		return false
	}
	if strings.Contains(key, "//") {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	// Ensure path.Clean does not alter the normalized path.
	return path.Clean(key) == key
}

func sanitizeExt(filename string) string {
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	if safeExtRe.MatchString(ext) {
		return ext
	}
	return ""
}

func (p *Presigner) presign(method, key string, extraSignedHeaders map[string]string, now time.Time) (string, error) {
	scheme := p.endpoint.Scheme
	host := p.endpoint.Host
	basePath := strings.TrimRight(p.endpoint.Path, "/")

	var objectPath string
	if p.forcePathStyle {
		objectPath = basePath + "/" + p.bucket + "/" + key
	} else {
		host = p.bucket + "." + host
		objectPath = basePath + "/" + key
	}
	canonicalURI := awsEncodePath(objectPath)

	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, p.region)
	expiresSec := int64(p.presignTTL / time.Second)
	if expiresSec < 1 {
		expiresSec = 1
	}

	hdrMap := map[string]string{
		"host": strings.ToLower(host),
	}
	for k, v := range extraSignedHeaders {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			hdrMap[lk] = strings.TrimSpace(v)
		}
	}

	headerNames := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)

	var canonicalHeaders strings.Builder
	for _, k := range headerNames {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(hdrMap[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")

	queryParams := [][2]string{
		{"X-Amz-Algorithm", "AWS4-HMAC-SHA256"},
		{"X-Amz-Credential", p.accessKey + "/" + scope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", strconv.FormatInt(expiresSec, 10)},
		{"X-Amz-SignedHeaders", signedHeaders},
	}
	sort.Slice(queryParams, func(i, j int) bool {
		if queryParams[i][0] != queryParams[j][0] {
			return queryParams[i][0] < queryParams[j][0]
		}
		return queryParams[i][1] < queryParams[j][1]
	})

	var canonicalQuery strings.Builder
	for i, kv := range queryParams {
		if i > 0 {
			canonicalQuery.WriteByte('&')
		}
		canonicalQuery.WriteString(awsEncode(kv[0]))
		canonicalQuery.WriteByte('=')
		canonicalQuery.WriteString(awsEncode(kv[1]))
	}

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery.String(),
		canonicalHeaders.String(),
		signedHeaders,
		"UNSIGNED-PAYLOAD",
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	signingKey := deriveSigningKey(p.secretKey, dateStamp, p.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	return fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s",
		scheme, host, canonicalURI, canonicalQuery.String(), signature), nil
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsEncodePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = awsEncode(seg)
	}
	res := strings.Join(parts, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func awsEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
