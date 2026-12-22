package yubikey

import "testing"

// realCardRefusal says why the tests against a real card (realcard_test.go) must not run here, or "". With CI set they run only in a
// run started by hand (workflow_dispatch) that also sets ATOOM_YUBIKEY_HARDWARE_RUN=1, which .github/workflows/hardware.yaml does and
// no other workflow. It has no build tag and reaches no card, so ordinary CI holds the rule.
func realCardRefusal(getenv func(string) string) string {
	switch getenv("CI") {
	case "", "false", "0":
		return ""
	}
	if getenv("ATOOM_YUBIKEY_HARDWARE_RUN") == "1" && getenv("GITHUB_EVENT_NAME") == "workflow_dispatch" {
		return ""
	}
	return "refused: CI is set; the tests against a real card are run by hand"
}

func TestRealCardRefusal(t *testing.T) {
	for _, c := range []struct {
		ci, optIn, event string
		refused          bool
	}{
		{"", "", "", false},
		{"false", "", "", false},
		{"0", "", "", false},
		{"true", "", "", true},
		{"true", "", "workflow_dispatch", true},
		{"true", "1", "", true},
		{"true", "1", "push", true},
		{"true", "1", "pull_request", true},
		{"true", "true", "workflow_dispatch", true},
		{"true", "1", "workflow_dispatch", false},
	} {
		env := map[string]string{"CI": c.ci, "ATOOM_YUBIKEY_HARDWARE_RUN": c.optIn, "GITHUB_EVENT_NAME": c.event}
		if got := realCardRefusal(func(k string) string { return env[k] }); (got != "") != c.refused {
			t.Errorf("CI=%q opt-in=%q event=%q: %q", c.ci, c.optIn, c.event, got)
		}
	}
}
