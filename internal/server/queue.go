package server

import (
	"container/heap"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/router"
)

// Request queue (POST /queue/chat/completions, LiteLLM's scheduler endpoint).
//
// A queued request is an ordinary chat completion — same authentication, model access, budgets, key rate
// limits, guardrails, cache, accounting — with one difference: when the model group has no capacity it waits
// instead of failing. "No capacity" means the router could not pick a deployment because all of them are
// cooling down or at their rpm / tpm / max_parallel limit (503 no_available_deployment with a retry hint), or
// the upstream itself answered 429. Anything else (bad request, auth, budget, the caller's own rate limit,
// upstream 5xx after retries and fallbacks) is returned immediately, exactly as on /v1/chat/completions.
//
// Scheduling: one queue per model group, ordered by priority (0 = most urgent, 255 = least, default 128; set
// with the body field "priority" or the X-Litellm-Priority / X-Stllm-Priority header), first-come first-served
// within a priority. Only the head of a queue probes for capacity (every 20–250 ms, following the router's
// retry hint), so waiting requests do not stampede the deployments, and a request that arrives while others
// wait queues behind them instead of overtaking. A waiting request keeps holding its key rate-limit slot
// (including max_parallel_requests), which bounds what one key can park.
//
// Bounds: queue.max_size waiting requests in total, queue.max_per_key per key, queue.max_wait per request
// (also ended by the client disconnecting). Over a bound the request fails fast with 503 queue_full; at the
// deadline it fails with the capacity error it was waiting on. The queue lives in the process: each replica
// queues on its own, and waiting requests are lost with the process like any in-flight request.

const (
	queueDefaultPriority = 128
	queueMaxPriority     = 255
	queuePollMin         = 20 * time.Millisecond
	queuePollMax         = 250 * time.Millisecond
	queueUpstreamPollMax = 2 * time.Second

	// CodeQueueFull is the error code of a request refused because the queue is at one of its bounds.
	CodeQueueFull = "queue_full"
)

type queueCtxKey struct{}

type queueWaiter struct {
	prio  int
	seq   uint64
	turn  chan struct{} // signalled when this waiter becomes the head of its queue
	index int           // heap index, -1 when not queued
	key   string
}

type waiterHeap []*queueWaiter

func (h waiterHeap) Len() int { return len(h) }
func (h waiterHeap) Less(i, j int) bool {
	if h[i].prio != h[j].prio {
		return h[i].prio < h[j].prio
	}
	return h[i].seq < h[j].seq
}
func (h waiterHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].index, h[j].index = i, j }
func (h *waiterHeap) Push(x any)   { w := x.(*queueWaiter); w.index = len(*h); *h = append(*h, w) }
func (h *waiterHeap) Pop() any {
	old := *h
	w := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	w.index = -1
	return w
}

// requestQueue is the in-process scheduler. The zero value is not usable; see newRequestQueue.
type requestQueue struct {
	mu     sync.Mutex
	groups map[string]*waiterHeap
	perKey map[string]int
	total  int
	seq    uint64

	// lifetime counters, for /queue/status
	enqueued, served, timedOut, rejected uint64
}

func newRequestQueue() *requestQueue {
	return &requestQueue{groups: map[string]*waiterHeap{}, perKey: map[string]int{}}
}

// busy reports whether requests are already waiting for the group (a newcomer must then queue behind them).
func (q *requestQueue) busy(group string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	h := q.groups[group]
	return h != nil && h.Len() > 0
}

// enqueue adds a waiter. It returns false when a bound is reached. A waiter that was queued before keeps its
// sequence number, so re-queueing after a failed attempt does not send it to the back.
func (q *requestQueue) enqueue(group string, w *queueWaiter, maxSize, maxPerKey int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.total >= maxSize || (w.key != "" && q.perKey[w.key] >= maxPerKey) {
		q.rejected++
		return false
	}
	h := q.groups[group]
	if h == nil {
		h = &waiterHeap{}
		q.groups[group] = h
	}
	if w.seq == 0 {
		q.seq++
		w.seq = q.seq
		q.enqueued++
	}
	heap.Push(h, w)
	q.total++
	if w.key != "" {
		q.perKey[w.key]++
	}
	q.signalHead(h)
	return true
}

func (q *requestQueue) signalHead(h *waiterHeap) {
	if h.Len() == 0 {
		return
	}
	select {
	case (*h)[0].turn <- struct{}{}:
	default:
	}
}

// remove takes the waiter out of its queue (no-op when it is not queued) and wakes the new head.
func (q *requestQueue) remove(group string, w *queueWaiter) {
	q.mu.Lock()
	defer q.mu.Unlock()
	h := q.groups[group]
	if h == nil || w.index < 0 || w.index >= h.Len() || (*h)[w.index] != w {
		return
	}
	heap.Remove(h, w.index)
	q.total--
	if w.key != "" {
		if q.perKey[w.key]--; q.perKey[w.key] <= 0 {
			delete(q.perKey, w.key)
		}
	}
	if h.Len() == 0 {
		delete(q.groups, group)
		return
	}
	q.signalHead(h)
}

func (q *requestQueue) isHead(group string, w *queueWaiter) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	h := q.groups[group]
	return h != nil && h.Len() > 0 && (*h)[0] == w
}

func (q *requestQueue) count(outcome *uint64) {
	q.mu.Lock()
	*outcome++
	q.mu.Unlock()
}

// queueStatus is the body of GET /queue/status.
type queueStatus struct {
	Waiting  int            `json:"waiting"`
	Groups   map[string]int `json:"groups"`
	MaxSize  int            `json:"max_size"`
	MaxWaitS float64        `json:"max_wait_seconds"`
	Enqueued uint64         `json:"enqueued_total"`
	Served   uint64         `json:"served_total"`
	TimedOut uint64         `json:"timed_out_total"`
	Rejected uint64         `json:"rejected_total"`
}

func (q *requestQueue) status() queueStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := queueStatus{Waiting: q.total, Groups: map[string]int{}, Enqueued: q.enqueued, Served: q.served, TimedOut: q.timedOut, Rejected: q.rejected}
	for g, h := range q.groups {
		s.Groups[g] = h.Len()
	}
	return s
}

// capacityError reports whether a routing error means "no capacity right now" and how long to wait before
// probing again.
func capacityError(e *core.Error) (wait time.Duration, ok bool) {
	switch {
	case e.Code == core.CodeNoDeployment && e.RetryAfter > 0:
		return min(max(e.RetryAfter, queuePollMin), queuePollMax), true
	case e.Upstream && e.Status == http.StatusTooManyRequests:
		// The upstream itself is rate limiting: probing means a real upstream call, so back off further.
		return min(max(e.RetryAfter, queuePollMax), queueUpstreamPollMax), true
	}
	return 0, false
}

// requestPriority reads the priority of a queued request and removes the body field (it is a gateway
// parameter, not an upstream one).
func requestPriority(r *http.Request, body map[string]any) (int, *core.Error) {
	bad := func() (int, *core.Error) {
		return 0, paramErr("priority", fmt.Sprintf("priority 必须是 0 到 %d 之间的整数 (0 最优先)", queueMaxPriority))
	}
	prio, set := queueDefaultPriority, false
	if v, has := body["priority"]; has {
		delete(body, "priority")
		if v != nil {
			n, ok := v.(json.Number)
			if !ok {
				return bad()
			}
			i, err := n.Int64()
			if err != nil || i < 0 || i > queueMaxPriority {
				return bad()
			}
			prio, set = int(i), true
		}
	}
	if !set {
		for _, name := range [...]string{"X-Stllm-Priority", "X-Litellm-Priority"} {
			if h := strings.TrimSpace(r.Header.Get(name)); h != "" {
				i, err := strconv.Atoi(h)
				if err != nil || i < 0 || i > queueMaxPriority {
					return bad()
				}
				prio = i
				break
			}
		}
	}
	return prio, nil
}

// handleQueuedChat serves POST /queue/chat/completions: the chat pipeline with queued routing.
func (a *App) handleQueuedChat() http.HandlerFunc {
	chat := a.handleChat(core.FormatOpenAI)
	return func(w http.ResponseWriter, r *http.Request) {
		chat(w, r.WithContext(context.WithValue(r.Context(), queueCtxKey{}, true)))
	}
}

// execute runs the routed call: directly for ordinary requests, through the request queue for queued ones.
func (st *state) execute(req router.Request, fn router.Attempt) (*router.Lease, error) {
	ctx := st.r.Context()
	fn = st.tr.wrapAttempt(st.endpoint, fn) // OpenTelemetry attempt spans + upstream trace context (no-op when off)
	if req.OnAttempt == nil {
		req.OnAttempt = st.noteAttempt // queue-time metric for callers that build their own router.Request
	}
	if ctx.Value(queueCtxKey{}) == nil {
		return st.a.router.Execute(ctx, req, fn)
	}
	prio, perr := requestPriority(st.r, st.body)
	if perr != nil {
		return nil, perr
	}
	st.w.Header().Set("X-Litellm-Priority", strconv.Itoa(prio))
	st.w.Header().Set("X-Stllm-Queue-Priority", strconv.Itoa(prio))

	q, cfg := st.a.queue, st.cfg.Queue
	group := st.group
	w := &queueWaiter{prio: prio, turn: make(chan struct{}, 1), index: -1}
	if st.id != nil && !st.id.IsMaster {
		w.key = st.id.KeyHash
	}
	start := time.Now()
	deadline := time.NewTimer(cfg.MaxWait.D())
	defer deadline.Stop()
	waited := func() {
		st.w.Header().Set("X-Stllm-Queue-Wait-Ms", strconv.FormatInt(time.Since(start).Milliseconds(), 10))
	}
	full := func() (*router.Lease, error) {
		e := core.NewError(http.StatusServiceUnavailable, CodeQueueFull, "请求队列已满, 请稍后重试 (request queue is full)")
		e.RetryAfter = time.Second
		return nil, e
	}

	queued := false // w is in the heap
	var last *core.Error
	attempt := func() (*router.Lease, *core.Error, bool) {
		started := false
		lease, err := st.a.router.Execute(ctx, req, func(c context.Context, dep *core.Deployment, upModel string) error {
			if !started {
				// Capacity was acquired: this request stops blocking the queue while its upstream call runs.
				started = true
				if queued {
					q.remove(group, w)
					queued = false
				}
			}
			return fn(c, dep, upModel)
		})
		if lease != nil {
			return lease, nil, started
		}
		return nil, core.AsError(err), started
	}

	// Nobody is waiting for this group: try right away, like an ordinary request.
	if !q.busy(group) {
		lease, e, _ := attempt()
		if lease != nil {
			return lease, nil
		}
		if _, capacity := capacityError(e); !capacity {
			return nil, e
		}
		last = e
	}
	for {
		if !queued {
			if !q.enqueue(group, w, cfg.MaxSize, cfg.MaxPerKey) {
				return full()
			}
			queued = true
		}
		if !q.isHead(group, w) {
			select {
			case <-w.turn:
				continue
			case <-deadline.C:
			case <-ctx.Done():
			}
		} else {
			lease, e, _ := attempt()
			if lease != nil {
				q.count(&q.served)
				waited()
				return lease, nil
			}
			wait, capacity := capacityError(e)
			if !capacity {
				if queued {
					q.remove(group, w)
				}
				waited()
				return nil, e
			}
			// Still without capacity. If the attempt got as far as an upstream call the waiter left the queue;
			// it re-queues at the top of the loop and, keeping its sequence number, gets its old place back.
			last = e
			t := time.NewTimer(wait)
			select {
			case <-t.C:
				continue
			case <-deadline.C:
			case <-ctx.Done():
			}
			t.Stop()
		}
		// deadline reached or client gone
		if queued {
			q.remove(group, w)
		}
		waited()
		if err := ctx.Err(); err != nil {
			e := core.NewError(router.StatusClientClosed, router.CodeClientClosed, "客户端已取消请求")
			e.Cause = err
			return nil, e
		}
		q.count(&q.timedOut)
		if last == nil {
			last = core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "模型 "+group+" 暂无可用容量")
		}
		c := *last
		c.Message = fmt.Sprintf("排队等待 %s 后仍无可用容量 (queue wait exceeded): %s", cfg.MaxWait.D(), last.Message)
		return nil, &c
	}
}

// queueStatusHandler serves GET /queue/status.
func (a *App) queueStatusHandler(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	s := a.queue.status()
	cfg := a.cfg.Load().Queue
	s.MaxSize, s.MaxWaitS = cfg.MaxSize, cfg.MaxWait.D().Seconds()
	writeJSON(w, 200, s)
	return nil
}
