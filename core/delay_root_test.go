package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type countingProxy struct {
	constant.Proxy
	calls  atomic.Int32
	delay  uint16
	dialer string
}

func (p *countingProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	p.calls.Add(1)
	time.Sleep(40 * time.Millisecond)
	return p.delay, nil
}

func (p *countingProxy) ProxyInfo() constant.ProxyInfo {
	return constant.ProxyInfo{DialerProxy: p.dialer}
}

func TestDelaySingleflightDeduplicatesConcurrentProbes(t *testing.T) {
	invalidateDelayCache()
	probe := &countingProxy{Proxy: namedProxy("shared-node"), delay: 42}
	tunnel.UpdateProxies(map[string]constant.Proxy{"shared-node": probe}, nil)
	t.Cleanup(func() {
		tunnel.UpdateProxies(nil, nil)
		invalidateDelayCache()
	})

	const callers = 12
	var wg sync.WaitGroup
	results := make([]*Delay, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = handleTestDelay(&TestDelayParams{
				ProxyName: "shared-node",
				TestUrl:   "http://127.0.0.1:1/dedup",
				Timeout:   2000,
			})
		}(i)
	}
	wg.Wait()

	if got := probe.calls.Load(); got != 1 {
		t.Fatalf("underlying URLTest called %d times for identical concurrent probes, want 1", got)
	}
	for i, res := range results {
		if res == nil || res.Value != 42 {
			t.Fatalf("caller %d got %+v, want Value=42", i, res)
		}
	}

	// Subsequent probe within coalesce window reuses cached positive observation unless forced.
	cached := handleTestDelay(&TestDelayParams{
		ProxyName: "shared-node",
		TestUrl:   "http://127.0.0.1:1/dedup",
		Timeout:   2000,
	})
	if cached == nil || cached.Value != 42 || probe.calls.Load() != 1 {
		t.Fatalf("expected coalesced hit without extra probe, got %+v calls=%d", cached, probe.calls.Load())
	}

	forced := handleTestDelay(&TestDelayParams{
		ProxyName: "shared-node",
		TestUrl:   "http://127.0.0.1:1/dedup",
		Timeout:   2000,
		Force:     true,
	})
	if forced == nil || forced.Value != 42 || probe.calls.Load() != 2 {
		t.Fatalf("expected Force=true to bypass coalesce window, got %+v calls=%d", forced, probe.calls.Load())
	}
}

func TestDelay100RoundsZeroLeakAndFdStability(t *testing.T) {
	invalidateDelayCache()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	const nodeCount = 32
	proxies := make(map[string]constant.Proxy, nodeCount)
	for i := 0; i < nodeCount; i++ {
		name := "stress-node-" + string(rune('A'+i))
		proxies[name] = &countingProxy{Proxy: namedProxy(name), delay: uint16(10 + i)}
	}
	tunnel.UpdateProxies(proxies, nil)
	t.Cleanup(func() {
		tunnel.UpdateProxies(nil, nil)
		invalidateDelayCache()
	})

	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()
	baselineFds := countOpenFds()

	for round := 0; round < 100; round++ {
		var wg sync.WaitGroup
		for name := range proxies {
			wg.Add(1)
			go func(n string) {
				defer wg.Done()
				res := handleTestDelay(&TestDelayParams{
					ProxyName: n,
					TestUrl:   srv.URL,
					Timeout:   1500,
					Force:     true,
				})
				if res == nil || res.Value <= 0 {
					t.Errorf("round %d node %s unexpected result: %+v", round, n, res)
				}
			}(name)
		}
		wg.Wait()
	}

	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	afterGoroutines := runtime.NumGoroutine()
	afterFds := countOpenFds()
	if afterGoroutines > baselineGoroutines+8 {
		t.Fatalf("goroutine leak after 100 rounds: before=%d after=%d", baselineGoroutines, afterGoroutines)
	}
	if baselineFds > 0 && afterFds > baselineFds+4 {
		t.Fatalf("fd leak after 100 rounds: before=%d after=%d", baselineFds, afterFds)
	}
	if inflight := delayInflightCount.Load(); inflight != 0 {
		t.Fatalf("delayInflightCount = %d after completion, want 0", inflight)
	}
}

func TestDnsUpdateAndProxyTopologyMethods(t *testing.T) {
	ok := handleUpdateSystemDNS(DnsUpdateParams{Servers: []string{"223.5.5.5:53", "119.29.29.29:53"}})
	if !ok {
		t.Fatal("handleUpdateSystemDNS returned false")
	}
	t.Cleanup(func() {
		handleUpdateSystemDNS(DnsUpdateParams{Servers: nil})
	})

	p := &countingProxy{Proxy: namedProxy("residential-exit"), delay: 55, dialer: "住宅前置控制"}
	tunnel.UpdateProxies(map[string]constant.Proxy{"residential-exit": p}, nil)
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })

	topo := handleGetProxyTopology()
	node, exists := topo["residential-exit"]
	if !exists {
		t.Fatal("missing node in proxy topology")
	}
	if node.DialerProxy != "住宅前置控制" {
		t.Fatalf("DialerProxy = %q, want %q", node.DialerProxy, "住宅前置控制")
	}

	diag := handleGetRuntimeDiagnostics()
	if diag.Goroutines <= 0 {
		t.Fatalf("invalid goroutines count in diagnostics: %+v", diag)
	}
}

func TestHomePortPlusYamlLosslessParse(t *testing.T) {
	fixturePath := filepath.Join("..", "test_fixtures", "homeport_plus.yaml")
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Skipf("local HomePort Plus fixture not present (%v)", err)
	}
	raw, err := config.UnmarshalRawConfig(data)
	if err != nil {
		t.Fatalf("UnmarshalRawConfig(homeport_plus.yaml) failed: %v", err)
	}
	if len(raw.ProxyProvider) != 2 {
		t.Fatalf("expected 2 proxy providers (CloudFisher, SakuraCat), got %d", len(raw.ProxyProvider))
	}
	if _, ok := raw.ProxyProvider["CloudFisher"]; !ok {
		t.Fatal("missing CloudFisher proxy-provider")
	}
	if _, ok := raw.ProxyProvider["SakuraCat"]; !ok {
		t.Fatal("missing SakuraCat proxy-provider")
	}
	foundDialerProxies := 0
	for _, proxyMap := range raw.Proxy {
		dialer, hasDialer := proxyMap["dialer-proxy"].(string)
		if !hasDialer || dialer == "" {
			continue
		}
		foundDialerProxies++
		parsed, parseErr := adapter.ParseProxy(proxyMap)
		if parseErr != nil {
			t.Fatalf("ParseProxy failed for %v: %v", proxyMap["name"], parseErr)
		}
		if parsed.ProxyInfo().DialerProxy != dialer {
			t.Fatalf("parsed DialerProxy = %q, want %q", parsed.ProxyInfo().DialerProxy, dialer)
		}
		_ = parsed.Close()
	}
	if foundDialerProxies == 0 {
		t.Fatal("expected at least one residential proxy with dialer-proxy")
	}
	if len(raw.ProxyGroup) < 10 {
		t.Fatalf("unexpected proxy-groups count: %d", len(raw.ProxyGroup))
	}
	if len(raw.Rule) < 100 {
		t.Fatalf("unexpected rules count: %d", len(raw.Rule))
	}
	if len(raw.RuleProvider) < 10 {
		t.Fatalf("unexpected rule-providers count: %d", len(raw.RuleProvider))
	}
}
