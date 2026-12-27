package k8sjob

import "testing"

// The worker has to stop before Kubernetes kills it, or the scan's error
// is lost with the pod -- and it has to follow the configured deadline,
// or raising that deadline buys a scan nothing.
func TestNewScanJob_WorkerTimeoutFollowsTheJobDeadline(t *testing.T) {
	for deadline, want := range map[int64]string{330: "297", 1200: "1080", 0: ""} {
		job := NewScanJob(ScanJobConfig{Name: "j", ActiveDeadlineSeconds: deadline})
		got := ""
		for _, e := range job.Spec.Template.Spec.Containers[0].Env {
			if e.Name == WorkerTimeoutEnv {
				got = e.Value
			}
		}
		if got != want {
			t.Errorf("deadline %d: %s = %q, want %q", deadline, WorkerTimeoutEnv, got, want)
		}
	}
}
