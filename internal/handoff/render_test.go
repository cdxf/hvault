package handoff

import (
	"strings"
	"testing"
)

func TestRenderHTML(t *testing.T) {
	md := "# Project: demo\nStatus: active\nLast agent: antigravity\n\n## Goal\nBuild **fast** `hvault` viewer with <script>alert(1)</script>.\n\n## Remaining\n- [x] Done step\n- [ ] Next step\n"
	got := RenderHTML(md)

	for _, want := range []string{
		"<h1>Project: demo</h1>",
		`class="md-meta-key">Status<`,
		"<h2>Goal</h2>",
		"<strong>fast</strong>",
		"<code>hvault</code>",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		`class="md-task done"`,
		`class="md-task"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderHTML missing %q\ngot:\n%s", want, got)
		}
	}
	if strings.Contains(got, "<script>") {
		t.Fatalf("RenderHTML failed to escape raw <script> tag:\n%s", got)
	}
}
