package webprobe

import "fmt"

// BenchmarkThresholds defines minimum CI quality gates for precision, recall, and false positives.
type BenchmarkThresholds struct {
	MinPrecision    float64 `json:"min_precision"`
	MinRecall       float64 `json:"min_recall"`
	MaxHardenedFPs  int     `json:"max_hardened_fps"`
	MaxFalsePosRate float64 `json:"max_false_pos_rate"`
}

// DefaultEnterpriseBenchmarkThresholds returns the Phase 4.2 roadmap CI gate targets.
func DefaultEnterpriseBenchmarkThresholds() BenchmarkThresholds {
	return BenchmarkThresholds{
		MinPrecision:    0.95,
		MinRecall:       0.80,
		MaxHardenedFPs:  0,
		MaxFalsePosRate: 0.05,
	}
}

// BenchmarkGroundTruth specifies expected vulnerabilities vs. hardened negative controls.
type BenchmarkGroundTruth struct {
	ExpectedVulnIDs []string `json:"expected_vuln_ids"`
	ObservedVulnIDs []string `json:"observed_vuln_ids"`
	HardenedFPs     int      `json:"hardened_fps"`
}

// BenchmarkKPIMetrics captures quantitative scanner quality metrics against ground truth.
type BenchmarkKPIMetrics struct {
	TruePositives   int                 `json:"true_positives"`
	FalsePositives  int                 `json:"false_positives"`
	FalseNegatives  int                 `json:"false_negatives"`
	HardenedFPs     int                 `json:"hardened_fps"`
	Precision       float64             `json:"precision"`
	Recall          float64             `json:"recall"`
	F1Score         float64             `json:"f1_score"`
	Passed          bool                `json:"passed"`
	FailureReasons  []string            `json:"failure_reasons,omitempty"`
	Thresholds      BenchmarkThresholds `json:"thresholds"`
}

// EvaluateBenchmarkKPI computes Precision, Recall, F1, and checks Phase 4.2 release gates.
func EvaluateBenchmarkKPI(gt BenchmarkGroundTruth, thresholds BenchmarkThresholds) BenchmarkKPIMetrics {
	expected := make(map[string]bool, len(gt.ExpectedVulnIDs))
	for _, id := range gt.ExpectedVulnIDs {
		expected[id] = true
	}
	observed := make(map[string]bool, len(gt.ObservedVulnIDs))
	for _, id := range gt.ObservedVulnIDs {
		observed[id] = true
	}

	tp := 0
	fp := gt.HardenedFPs
	for id := range observed {
		if expected[id] {
			tp++
		} else {
			fp++
		}
	}
	fn := 0
	for id := range expected {
		if !observed[id] {
			fn++
		}
	}

	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 1.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	f1 := 0.0
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}

	var failures []string
	if precision < thresholds.MinPrecision {
		failures = append(failures, fmt.Sprintf("precision %.4f < min %.4f", precision, thresholds.MinPrecision))
	}
	if recall < thresholds.MinRecall {
		failures = append(failures, fmt.Sprintf("recall %.4f < min %.4f", recall, thresholds.MinRecall))
	}
	if gt.HardenedFPs > thresholds.MaxHardenedFPs {
		failures = append(failures, fmt.Sprintf("hardened target false positives %d > max %d", gt.HardenedFPs, thresholds.MaxHardenedFPs))
	}

	return BenchmarkKPIMetrics{
		TruePositives:  tp,
		FalsePositives: fp,
		FalseNegatives: fn,
		HardenedFPs:    gt.HardenedFPs,
		Precision:      precision,
		Recall:         recall,
		F1Score:        f1,
		Passed:         len(failures) == 0,
		FailureReasons: failures,
		Thresholds:     thresholds,
	}
}
