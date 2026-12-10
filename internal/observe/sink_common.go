package observe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// Helpers shared by the object-storage / log-service / search sinks (sink_*.go).

// sendFunc builds one attempt's request. It is called once per attempt so every attempt carries a fresh body
// reader and, where the protocol signs a timestamp, a fresh signature.
type sendFunc func(ctx context.Context) (*http.Request, error)

// sendRetry runs build+Do up to tries times, retrying network errors and 5xx/429/408 with exponential backoff
// (a Retry-After answer of up to 30s is honoured instead). It returns the final status and (bounded) body.
// Errors never contain the request URL.
func sendRetry(ctx context.Context, client *http.Client, tries int, backoff time.Duration, build sendFunc) (int, []byte, error) {
	var lastErr error
	wait := time.Duration(0)
	for attempt := 0; attempt < tries; attempt++ {
		if attempt > 0 {
			d := backoff << (attempt - 1)
			if wait > 0 {
				d = wait
			}
			if err := sleepCtx(ctx, d); err != nil {
				return 0, nil, fmt.Errorf("%s (aborted: %w)", redactErr(lastErr), err)
			}
		}
		wait = 0
		req, err := build(ctx)
		if err != nil {
			return 0, nil, errors.New(redactErr(err))
		}
		if req.Header.Get("User-Agent") == "" {
			req.Header.Set("User-Agent", "stllm-gateway")
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = errors.New(redactErr(err))
			if ctx.Err() != nil {
				return 0, nil, lastErr
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, sinkMaxRespBody))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, sinkMaxRespBody))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.StatusCode, body, nil
		}
		lastErr = &httpStatusError{Status: resp.StatusCode, Body: string(body)}
		if !retryableStatus(resp.StatusCode) {
			return resp.StatusCode, body, lastErr
		}
		if secs, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil && secs > 0 {
			wait = min(time.Duration(secs)*time.Second, 30*time.Second)
		}
	}
	return 0, nil, lastErr
}

// sinkMaxRespBody bounds what is read of a sink endpoint's answer (bulk APIs answer per item).
const sinkMaxRespBody = 4 << 20

var gzipPool = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// gzipBytes compresses b.
func gzipBytes(b []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(b)/4 + 64)
	zw := gzipPool.Get().(*gzip.Writer)
	zw.Reset(&out)
	_, _ = zw.Write(b)
	_ = zw.Close()
	gzipPool.Put(zw)
	return out.Bytes()
}

// newSinkHTTPClient is newHTTPClient with optional TLS settings (private CA, skip verification).
func newSinkHTTPClient(timeout time.Duration, skipVerify bool, caFile string) (*http.Client, error) {
	c := newHTTPClient(timeout)
	if !skipVerify && caFile == "" {
		return c, nil
	}
	tr := c.Transport.(*http.Transport)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify} //nolint:gosec // operator opt-in for private endpoints
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("读取 ca_file 失败: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file 中没有可用的 PEM 证书")
		}
		cfg.RootCAs = pool
	}
	tr.TLSClientConfig = cfg
	return c, nil
}

// instanceID identifies this process among replicas writing to the same destination: host name plus a random
// suffix, restricted to characters that are safe in object keys.
func instanceID() string {
	host, _ := os.Hostname()
	clean := make([]byte, 0, len(host))
	for i := 0; i < len(host) && len(clean) < 40; i++ {
		c := host[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			clean = append(clean, c)
		}
	}
	if len(clean) == 0 {
		clean = []byte("stllm")
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return string(clean) + "-" + hex.EncodeToString(b[:])
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}
