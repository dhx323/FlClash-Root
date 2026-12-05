package core

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

const (
	delayTestConcurrency    = 50
	defaultTestURL          = "https://www.gstatic.com/generate_204"
	defaultDelayTestTimeout = 5 * time.Second
	delayCoalesceWindow     = 4 * time.Second
)

type delayFlight struct {
	done   chan struct{}
	result *Delay
}

type delayCacheEntry struct {
	value      int32
	recordedAt time.Time
}

var (
	delayTestSlots     = make(slots, delayTestConcurrency)
	anyDelayTestStatus utils.IntRanges[uint16]

	testURL                 atomic.Pointer[string]
	missingDelayTestProxyAt atomic.Int64

	delayFlightMu      sync.Mutex
	delayFlights       = map[string]*delayFlight{}
	delayCacheMu       sync.RWMutex
	delayCache         = map[string]delayCacheEntry{}
	delayInflightCount atomic.Int64
	delayDedupHits     atomic.Uint64
	delayCacheHits     atomic.Uint64
	delayTotalCalls    atomic.Uint64
)

func setTestURL(url string) {
	if url == "" {
		return
	}
	constant.DefaultTestURL = url
	testURL.Store(&url)
}

func currentTestURL() string {
	if url := testURL.Load(); url != nil && *url != "" {
		return *url
	}
	return defaultTestURL
}

const (
	delayTimedOut int32 = -1
	delayFailed   int32 = -2
)

func delayValue(delay uint16, timedOut bool) int32 {
	switch {
	case delay > 0:
		return int32(delay)
	case timedOut:
		return delayTimedOut
	default:
		return delayFailed
	}
}

func delayKey(proxyName, url string) string {
	return proxyName + "\x00" + url
}

func recordDelayObservation(proxyName, url string, value int32) {
	if value <= 0 || proxyName == "" || url == "" {
		return
	}
	delayCacheMu.Lock()
	delayCache[delayKey(proxyName, url)] = delayCacheEntry{
		value:      value,
		recordedAt: time.Now(),
	}
	delayCacheMu.Unlock()
}

func lookupFreshDelay(proxyName, url string) (int32, bool) {
	delayCacheMu.RLock()
	entry, ok := delayCache[delayKey(proxyName, url)]
	delayCacheMu.RUnlock()
	if !ok {
		return 0, false
	}
	if time.Since(entry.recordedAt) > delayCoalesceWindow {
		return 0, false
	}
	return entry.value, true
}

func invalidateDelayCache() {
	delayCacheMu.Lock()
	clear(delayCache)
	delayCacheMu.Unlock()
}

// A name the tunnel does not know is what an apply that fell back to the
// default config looks like: every node of the profile fails its test. Say so
// once a second, not once per node, so the log names the real failure.
func reportMissingDelayTestProxy(name string) {
	now := time.Now().UnixNano()
	last := missingDelayTestProxyAt.Load()
	if last != 0 && now-last < int64(time.Second) {
		return
	}
	if !missingDelayTestProxyAt.CompareAndSwap(last, now) {
		return
	}
	logError("delay test: %q is not part of the applied config", name)
}

// A nil answer means the test never got a slot, which says nothing about the proxy.
func handleTestDelay(params *TestDelayParams) *Delay {
	delayTotalCalls.Add(1)
	url := params.TestUrl
	if url == "" {
		url = currentTestURL()
	}
	result := &Delay{Name: params.ProxyName, Url: url, Value: delayFailed}

	proxy := lookupProxy(params.ProxyName)
	if proxy == nil {
		reportMissingDelayTestProxy(params.ProxyName)
		return result
	}

	if !params.Force {
		if fresh, ok := lookupFreshDelay(proxy.Name(), url); ok {
			delayCacheHits.Add(1)
			result.Value = fresh
			return result
		}
	}

	key := delayKey(proxy.Name(), url)
	delayFlightMu.Lock()
	if existing, ok := delayFlights[key]; ok {
		delayFlightMu.Unlock()
		delayDedupHits.Add(1)
		<-existing.done
		if existing.result == nil {
			return nil
		}
		copied := *existing.result
		return &copied
	}
	flight := &delayFlight{done: make(chan struct{})}
	delayFlights[key] = flight
	delayInflightCount.Add(1)
	delayFlightMu.Unlock()

	var probeResult *Delay
	defer func() {
		flight.result = probeResult
		close(flight.done)
		delayFlightMu.Lock()
		if delayFlights[key] == flight {
			delete(delayFlights, key)
		}
		delayFlightMu.Unlock()
		delayInflightCount.Add(-1)
	}()

	timeout, configured := configuredTestTimeout(proxy.Name(), url)
	if !configured {
		timeout = timeoutFromMillis(params.Timeout, defaultDelayTestTimeout)
	}
	if !delayTestSlots.acquireWithin(context.Background(), timeout) {
		return nil
	}
	defer delayTestSlots.release()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	delay, err := proxy.URLTest(ctx, url, anyDelayTestStatus)
	if err != nil {
		delay = 0
	}
	result.Value = delayValue(delay, ctx.Err() != nil)
	if result.Value > 0 {
		recordDelayObservation(proxy.Name(), url, result.Value)
	}
	probeResult = result
	return probeResult
}

type testTimeoutProvider interface {
	TestTimeout(url string) (time.Duration, bool)
}

// The longest stands, so no scheduled check passes a node the manual test fails.
func configuredTestTimeout(name, url string) (time.Duration, bool) {
	var longest time.Duration
	for _, pd := range tunnel.ProvidersSnapshot() {
		timed, ok := pd.(testTimeoutProvider)
		if !ok {
			continue
		}
		timeout, ok := timed.TestTimeout(url)
		if !ok || timeout <= longest {
			continue
		}
		if slices.ContainsFunc(pd.Proxies(), func(p constant.Proxy) bool { return p.Name() == name }) {
			longest = timeout
		}
	}
	return longest, longest > 0
}
