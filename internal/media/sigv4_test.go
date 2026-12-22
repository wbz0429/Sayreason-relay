package media

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSigV4PresignPutAndGetIsolation(t *testing.T) {
	fixedNow := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)

	p, err := NewPresigner(PresignerOptions{
		Endpoint:       "https://oss-cn-hangzhou.aliyuncs.com",
		Bucket:         "dfcode-relay-media",
		Region:         "cn-hangzhou",
		AccessKey:      "AKIA_TEST_KEY",
		SecretKey:      "SECRET_TEST_KEY",
		ForcePathStyle: false,
		MaxBytes:       20 * 1024 * 1024,
		PresignTTL:     5 * time.Minute,
		NowFunc:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewPresigner failed: %v", err)
	}

	// 1. Valid presign PUT enforces userId prefix & SigV4 params
	putResp, err := p.PresignPut("user_alice", PresignPutRequest{
		ContentType: "image/png",
		SizeBytes:   1024 * 1024,
		Filename:    "Screenshot.PNG",
	})
	if err != nil {
		t.Fatalf("PresignPut failed: %v", err)
	}
	if !strings.HasPrefix(putResp.Key, "users/user_alice/20261222/") || !strings.HasSuffix(putResp.Key, ".png") {
		t.Fatalf("unexpected generated key: %q", putResp.Key)
	}
	if putResp.Method != "PUT" || putResp.Headers["Content-Type"] != "image/png" {
		t.Fatalf("unexpected put response metadata: %+v", putResp)
	}
	parsedPut, err := url.Parse(putResp.URL)
	if err != nil {
		t.Fatalf("invalid presigned PUT URL: %v", err)
	}
	if parsedPut.Host != "dfcode-relay-media.oss-cn-hangzhou.aliyuncs.com" {
		t.Fatalf("expected virtual-host style host, got %s", parsedPut.Host)
	}
	q := parsedPut.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
		q.Get("X-Amz-Credential") != "AKIA_TEST_KEY/20261222/cn-hangzhou/s3/aws4_request" ||
		q.Get("X-Amz-Date") != "20261222T083000Z" ||
		q.Get("X-Amz-Expires") != "300" ||
		q.Get("X-Amz-SignedHeaders") != "content-type;host" ||
		len(q.Get("X-Amz-Signature")) != 64 {
		t.Fatalf("unexpected SigV4 query parameters: %v", q)
	}

	// 2. Oversized media (> 20 MiB) rejected
	if _, err := p.PresignPut("user_alice", PresignPutRequest{
		ContentType: "application/octet-stream",
		SizeBytes:   20*1024*1024 + 1,
	}); !errors.Is(err, ErrMediaTooLarge) {
		t.Fatalf("expected ErrMediaTooLarge, got %v", err)
	}

	// 3. Owner presign GET succeeds
	getResp, err := p.PresignGet("user_alice", putResp.Key)
	if err != nil {
		t.Fatalf("owner PresignGet failed: %v", err)
	}
	parsedGet, err := url.Parse(getResp.URL)
	if err != nil {
		t.Fatalf("invalid presigned GET URL: %v", err)
	}
	if parsedGet.Query().Get("X-Amz-SignedHeaders") != "host" || len(parsedGet.Query().Get("X-Amz-Signature")) != 64 {
		t.Fatalf("unexpected GET SigV4 params: %v", parsedGet.Query())
	}

	// 4. Cross-user & path traversal presign GET MUST be rejected with ErrKeyForbidden
	badKeys := []string{
		putResp.Key, // requested as user_bob below
		"users/user_bob/../user_alice/20261222/x.png",
		"users/user_bob//20261222/x.png",
		"users/user_bob/",
		"/users/user_bob/x.png",
		"users/user_bob/a\\b.png",
	}
	for _, k := range badKeys {
		if _, err := p.PresignGet("user_bob", k); !errors.Is(err, ErrKeyForbidden) {
			t.Fatalf("expected ErrKeyForbidden for user_bob accessing %q, got %v", k, err)
		}
	}
}

func TestSigV4PathStyleMinIO(t *testing.T) {
	p, err := NewPresigner(PresignerOptions{
		Endpoint:       "http://127.0.0.1:9000",
		Bucket:         "relay",
		Region:         "us-east-1",
		AccessKey:      "minio",
		SecretKey:      "miniopass",
		ForcePathStyle: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.PresignPut("u1", PresignPutRequest{SizeBytes: 512, ContentType: "text/plain", Filename: "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(res.URL)
	if u.Host != "127.0.0.1:9000" || !strings.HasPrefix(u.Path, "/relay/users/u1/") {
		t.Fatalf("unexpected path-style URL: %s", res.URL)
	}
}
