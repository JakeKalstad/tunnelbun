package agent

import "testing"

func TestMetricsTotals(t *testing.T) {
	c, m, ok := metricsTotals([]byte(`{"items":[{"usage":{"cpu":"150000000n","memory":"512Mi"}},{"usage":{"cpu":"250m","memory":"1Gi"}}]}`))
	if !ok || c != 400 || m != 1536 {
		t.Fatal(c, m, ok)
	}
	if _, _, ok = metricsTotals([]byte(`{"items":[{"usage":{"cpu":"bad","memory":"1Gi"}}]}`)); ok {
		t.Fatal("invalid quantity accepted")
	}
}
