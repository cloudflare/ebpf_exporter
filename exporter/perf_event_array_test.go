package exporter

import (
	"reflect"
	"testing"

	"github.com/cloudflare/ebpf_exporter/v2/config"
	"github.com/cloudflare/ebpf_exporter/v2/decoder"
	"github.com/prometheus/client_golang/prometheus"
)

func TestPerfEventArraySinkDecodeError(t *testing.T) {
	decoders, err := decoder.NewSet(0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}

	sink := &perfEventArraySink{
		counterConfig: config.Counter{
			Name: "test_total",
			Labels: []config.Label{
				{Name: "value", Size: 8, Decoders: []config.Decoder{{Name: "uint"}}},
			},
		},
	}
	sink.resetCounterVec()

	errorCounter := prometheus.NewCounter(prometheus.CounterOpts{Name: "errors_total"})

	receiveCh := make(chan []byte, 2)
	receiveCh <- []byte{1, 0, 0, 0} // too short for the configured label
	receiveCh <- []byte{1, 0, 0, 0, 0, 0, 0, 0}
	close(receiveCh)

	sink.receive(decoders, receiveCh, errorCounter)

	registry := prometheus.NewRegistry()
	registry.MustRegister(errorCounter, sink.counterVec)

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	values := map[string]float64{}
	for _, family := range families {
		values[family.GetName()] = family.GetMetric()[0].GetCounter().GetValue()
	}

	expected := map[string]float64{
		"errors_total":             1,
		"ebpf_exporter_test_total": 1,
	}
	if !reflect.DeepEqual(values, expected) {
		t.Errorf("expected metrics %v, got %v", expected, values)
	}
}
