package decoder

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cloudflare/ebpf_exporter/v2/cgroup"
	"github.com/cloudflare/ebpf_exporter/v2/config"
	"github.com/cloudflare/ebpf_exporter/v2/kallsyms"
	lru "github.com/hashicorp/golang-lru/v2"
)

// ErrSkipLabelSet instructs exporter to skip label set
var ErrSkipLabelSet = errors.New("this label set should be skipped")

// Decoder transforms byte field value into a byte value representing string
// to either use as an input for another Decoder or to use as the final
// label value for Prometheus metrics
type Decoder interface {
	Decode(in []byte, conf config.Decoder) ([]byte, error)
}

// skipKey identifies bytes rejected for a metric. Another metric with different
// decoders may keep the same bytes.
type skipKey struct {
	metric string
	value  string
}

// Set is a set of Decoders that may be applied to produce a label
type Set struct {
	mu        sync.Mutex
	decoders  map[string]Decoder
	cache     map[string]map[string][]string
	lruCache  map[string]*lru.Cache[string, []string]
	cacheSize int
	skipCache *lru.Cache[skipKey, struct{}]
}

// NewSet creates a Set with all known decoders
func NewSet(cacheSize, skipCacheSize int, monitor *cgroup.Monitor) (*Set, error) {
	ksym, err := kallsyms.NewDecoder("/proc/kallsyms")
	if err != nil {
		return nil, fmt.Errorf("error creating ksym decoder: %w", err)
	}

	s := &Set{
		decoders: map[string]Decoder{
			"cgroup":       &CGroup{monitor},
			"dname":        &Dname{},
			"errno":        &Errno{},
			"hex":          &Hex{},
			"ifname":       &IfName{},
			"inet_ip":      &InetIP{},
			"kstack":       &KStack{ksym},
			"ksym":         &KSym{ksym},
			"lbr":          &LBR{ksym},
			"majorminor":   &MajorMinor{},
			"pci_class":    &PCIClass{},
			"pci_device":   &PCIDevice{},
			"pci_subclass": &PCISubClass{},
			"pci_vendor":   &PCIVendor{},
			"regexp":       &Regexp{},
			"static_map":   &StaticMap{},
			"string":       &String{},
			"syscall":      &Syscall{},
			"uint":         &UInt{},
		},
		cache:     map[string]map[string][]string{},
		lruCache:  map[string]*lru.Cache[string, []string]{},
		cacheSize: cacheSize,
	}

	if skipCacheSize > 0 {
		skipCache, err := lru.New[skipKey, struct{}](skipCacheSize)
		if err != nil {
			return nil, err
		}
		s.skipCache = skipCache
	}
	return s, nil
}

// decode transforms input byte field into a string according to configuration
func (s *Set) decode(in []byte, label config.Label) ([]byte, error) {
	result := in

	for _, decoder := range label.Decoders {
		if _, ok := s.decoders[decoder.Name]; !ok {
			return result, fmt.Errorf("unknown decoder %q", decoder.Name)
		}

		decoded, err := s.decoders[decoder.Name].Decode(result, decoder)
		if err != nil {
			if errors.Is(err, ErrSkipLabelSet) {
				return decoded, err
			}

			return decoded, fmt.Errorf("error decoding with decoder %q: %w", decoder.Name, err)
		}

		result = decoded
	}

	return result, nil
}

// DecodeLabelsForMetrics transforms eBPF map key bytes into a list of label values
// according to configuration (different label sets require different names).
// This decoder method variant does caching and is suitable for metrics.
func (s *Set) DecodeLabelsForMetrics(in []byte, name string, labels []config.Label) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// string(in) must not be a variable to avoid allocation:
	// * https://github.com/golang/go/commit/f5f5a8b6209f8
	if cached, ok := s.cacheGet(name, string(in)); ok {
		return cached, nil
	}

	// Also check the skip cache if the input would have return ErrSkipLabelSet
	// and return the error early.
	if s.skipCache != nil {
		if _, ok := s.skipCache.Get(skipKey{name, string(in)}); ok {
			return nil, ErrSkipLabelSet
		}
	}

	values, err := s.decodeLabels(in, name, labels)
	if err != nil {
		return nil, err
	}

	s.cacheAdd(name, string(in), values)

	return values, nil
}

// cacheGet returns cached label values for the given metric name and raw key.
func (s *Set) cacheGet(name, key string) ([]string, bool) {
	if s.cacheSize > 0 {
		cache, ok := s.lruCache[name]
		if !ok {
			return nil, false
		}

		return cache.Get(key)
	}

	values, ok := s.cache[name][key]

	return values, ok
}

// cacheAdd stores decoded label values for the given metric name and raw key.
func (s *Set) cacheAdd(name, key string, values []string) {
	if s.cacheSize > 0 {
		cache, ok := s.lruCache[name]
		if !ok {
			var err error
			cache, err = lru.New[string, []string](s.cacheSize)
			if err != nil {
				return
			}

			s.lruCache[name] = cache
		}

		cache.Add(key, values)

		return
	}

	cache, ok := s.cache[name]
	if !ok {
		cache = map[string][]string{}
		s.cache[name] = cache
	}

	cache[key] = values
}

// DecodeLabelsForTracing transforms eBPF map key bytes into a list of label values
// according to configuration (different label sets require different names).
// This decoder method variant does not do caching and is suitable for tracing.
func (s *Set) DecodeLabelsForTracing(in []byte, labels []config.Label) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.decodeLabels(in, "", labels)
}

// decodeLabels is the inner function of DecodeLabels without any caching
func (s *Set) decodeLabels(in []byte, metric string, labels []config.Label) ([]string, error) {
	values := make([]string, len(labels))

	off := uint(0)

	totalSize := uint(0)
	for _, label := range labels {
		size := label.Size
		if size == 0 {
			return nil, fmt.Errorf("error decoding label %q: size is zero or not set", label.Name)
		}

		totalSize += size + label.Padding
	}

	if totalSize != uint(len(in)) {
		return nil, fmt.Errorf("error decoding labels: total size of key %#v is %d bytes, but we have labels to decode %d", in, len(in), totalSize)
	}

	for i, label := range labels {
		if len(label.Decoders) == 0 {
			return nil, fmt.Errorf("error decoding label %q: no decoders set", label.Name)
		}

		size := label.Size

		raw := in[off : off+size]

		decoded, err := s.decode(raw, label)
		if err != nil {
			// Only metrics use the skip cache, tracing passes no metric name.
			if metric != "" && s.skipCache != nil && errors.Is(err, ErrSkipLabelSet) {
				s.skipCache.Add(skipKey{metric, string(raw)}, struct{}{})
			}

			return nil, err
		}

		off += size + label.Padding

		values[i] = string(decoded)
	}

	return values, nil
}
