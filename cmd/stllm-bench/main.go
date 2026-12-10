// Command stllm-bench is a small load generator for the gateway (or any OpenAI-compatible endpoint).
//
//	stllm-bench -url http://127.0.0.1:4000 -key sk-... -model chat-ok -c 200 -d 20s [-stream]
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:4000", "base URL")
	key := flag.String("key", "", "API key")
	model := flag.String("model", "chat-ok", "model name")
	conc := flag.Int("c", 100, "concurrent connections")
	dur := flag.Duration("d", 10*time.Second, "test duration")
	stream := flag.Bool("stream", false, "use stream=true")
	prompt := flag.String("prompt", "请用一句话介绍你自己。", "user message")
	flag.Parse()

	body := []byte(fmt.Sprintf(`{"model":%q,"stream":%v,"messages":[{"role":"user","content":%q}]}`, *model, *stream, *prompt))
	tr := &http.Transport{MaxIdleConns: *conc * 2, MaxIdleConnsPerHost: *conc * 2, MaxConnsPerHost: *conc * 2}
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}

	var ok, failed int64
	var mu sync.Mutex
	var lat []time.Duration
	statuses := map[int]int{}
	deadline := time.Now().Add(*dur)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]time.Duration, 0, 4096)
			localStatus := map[int]int{}
			for time.Now().Before(deadline) {
				req, _ := http.NewRequest("POST", *url+"/v1/chat/completions", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+*key)
				t0 := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					atomic.AddInt64(&failed, 1)
					localStatus[0]++
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				local = append(local, time.Since(t0))
				localStatus[resp.StatusCode]++
				if resp.StatusCode == 200 {
					atomic.AddInt64(&ok, 1)
				} else {
					atomic.AddInt64(&failed, 1)
				}
			}
			mu.Lock()
			lat = append(lat, local...)
			for k, v := range localStatus {
				statuses[k] += v
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	fmt.Printf("requests=%d ok=%d failed=%d elapsed=%s rps=%.0f\n", ok+failed, ok, failed, elapsed.Round(time.Millisecond), float64(ok+failed)/elapsed.Seconds())
	fmt.Printf("latency p50=%s p90=%s p99=%s max=%s\n", pct(0.5), pct(0.9), pct(0.99), pct(1))
	fmt.Printf("status=%v\n", statuses)
	if failed > 0 {
		os.Exit(1)
	}
}
