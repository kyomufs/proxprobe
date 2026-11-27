package emit

import (
	"strings"
	"testing"
)

func TestRenderReportSeparatesUncheckedFromAlive(t *testing.T) {
	body := string(RenderReport(Report{
		Checks:  "none",
		Dedupe:  "strict",
		Written: 1,
		Nodes: []ReportNode{{
			Name: "NL 1", Proto: "vless", Server: "1.2.3.4", Port: 443,
			OK: true, Unchecked: true, Check: "none",
		}},
	}))
	if !strings.Contains(body, "unchecked 1") {
		t.Errorf("report does not mark the node unchecked:\n%s", body)
	}
	if strings.Contains(body, "alive 1") {
		t.Errorf("report calls an unprobed node alive:\n%s", body)
	}
	if !strings.Contains(body, "dead 0") {
		t.Errorf("report counts an unprobed node as dead:\n%s", body)
	}
}
