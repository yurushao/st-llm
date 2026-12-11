package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/provider"
)

// The reconciler of asynchronous objects.
//
// A video job, a fine-tuning job, an assistant run and an eval run are billed when the gateway sees them finished. Seeing
// that only on the client's own polls would let a caller submit paid work and never look at it again, so the
// gateway polls every unfinished object itself: the ones created on this replica are tracked in memory, and a
// periodic scan of the ownership index picks up the ones created on other replicas (or before a restart).
// Several replicas may poll the same object; the object's billed flag (a compare-and-set in the database)
// makes sure it is billed once. An object that is still unfinished after jobMaxAge is given up.

const (
	jobScanInterval = 10 * time.Minute
	jobMaxAge       = 7 * 24 * time.Hour
	jobBatch        = 256 // objects polled per tick
	jobParallel     = 4
)

// jobKinds are the object kinds that finish asynchronously.
var jobKinds = []string{kindVideo, kindFineTune, kindRun, kindEvalRun}

type objectJobs struct {
	mu       sync.Mutex
	pending  map[[2]string]time.Time // (kind, id) -> first seen
	lastScan time.Time
}

func (a *App) trackJob(kind, id string) {
	j := &a.ext.jobs
	j.mu.Lock()
	if j.pending == nil {
		j.pending = map[[2]string]time.Time{}
	}
	if _, ok := j.pending[[2]string{kind, id}]; !ok {
		j.pending[[2]string{kind, id}] = time.Now()
	}
	j.mu.Unlock()
}

func (a *App) untrackJob(kind, id string) {
	j := &a.ext.jobs
	j.mu.Lock()
	delete(j.pending, [2]string{kind, id})
	j.mu.Unlock()
}

func (a *App) startObjectJobs(cfg *config.Config) {
	interval := cfg.General.ObjectPollInterval.D()
	if interval <= 0 {
		interval = 30 * time.Second
	}
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-a.stop:
				return
			case <-tick.C:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				a.reconcileJobs(ctx)
				cancel()
			}
		}
	}()
}

// reconcileJobs polls the unfinished objects once.
func (a *App) reconcileJobs(ctx context.Context) {
	j := &a.ext.jobs
	j.mu.Lock()
	scan := time.Since(j.lastScan) >= jobScanInterval
	if scan {
		j.lastScan = time.Now()
	}
	j.mu.Unlock()
	if scan { // objects created elsewhere
		cutoff := time.Now().Add(-jobMaxAge).Unix()
		for _, kind := range jobKinds {
			for _, o := range a.ext.objects.List(kind, "") {
				if !o.Billed && o.Created >= cutoff {
					a.trackJob(kind, o.ID)
				}
			}
		}
	}
	j.mu.Lock()
	refs := make([][2]string, 0, len(j.pending))
	for ref, since := range j.pending {
		if time.Since(since) > jobMaxAge {
			delete(j.pending, ref)
			continue
		}
		if len(refs) < jobBatch {
			refs = append(refs, ref)
		}
	}
	j.mu.Unlock()
	sem := make(chan struct{}, jobParallel)
	var wg sync.WaitGroup
	for _, ref := range refs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(kind, id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if a.pollJob(ctx, kind, id) {
				a.untrackJob(kind, id)
			}
		}(ref[0], ref[1])
	}
	wg.Wait()
}

// pollJob reads one unfinished object from its deployment and hands it to the kind's observer. It reports
// whether the object needs no further polling.
func (a *App) pollJob(ctx context.Context, kind, id string) (settled bool) {
	o, ok := a.ext.objects.Get(kind, id)
	if !ok || o.Billed {
		return true // deleted, or settled by a client poll / another replica
	}
	dep := a.objectDeployment(o)
	if dep == nil {
		return false // the deployment may come back with the next configuration
	}
	call := provider.Call{Method: http.MethodGet, Path: "/" + o.ID}
	switch kind {
	case kindVideo:
		call.Endpoint = core.EndpointVideos
	case kindFineTune:
		call.Endpoint = core.EndpointFineTuning
	case kindRun:
		parent := o.meta().Parent
		if _, valid := resourceID(parent); !valid {
			return true
		}
		call.Endpoint, call.Path, call.Header = core.EndpointThreads, "/"+parent+"/runs/"+o.ID, assistantsBeta(nil)
	case kindEvalRun:
		parent := o.meta().Parent
		if _, valid := resourceID(parent); !valid {
			return true
		}
		call.Endpoint, call.Path = core.EndpointEvals, "/"+parent+"/runs/"+o.ID
	default:
		return true
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := a.upstream.Do(cctx, dep, call)
	if err != nil {
		if core.AsError(err).Status == http.StatusNotFound { // gone upstream: nothing left to observe
			_, _ = a.ext.objects.MarkBilled(kind, id)
			return true
		}
		return false
	}
	switch kind {
	case kindVideo:
		return a.observeVideo(nil, o, dep, resp.Body)
	case kindFineTune:
		return a.observeFineTune(nil, o, dep, resp.Body)
	case kindEvalRun:
		return a.observeEvalRun(nil, o, dep, resp.Body)
	default:
		return a.observeRun(nil, o, dep, resp.Body)
	}
}
