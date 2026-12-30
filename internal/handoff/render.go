package handoff

import (
	"bufio"
	"html"
	"regexp"
	"strings"
)

var (
	inlineCodeRe = regexp.MustCompile("`([^`]+)`")
	boldRe       = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	italicRe     = regexp.MustCompile(`\*([^*]+)\*`)
	linkRe       = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)
	orderedRe    = regexp.MustCompile(`^\d+\.\s+(.*)$`)
)

// RenderHTML converts a handoff.md Markdown document into safe, styled HTML.
// All raw input is HTML-escaped before Markdown formatting is applied.
func RenderHTML(md string) string {
	var out strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(md))

	inCode := false
	inUL := false
	inOL := false
	inTaskList := false

	closeLists := func() {
		if inUL {
			out.WriteString("</ul>\n")
			inUL = false
		}
		if inTaskList {
			out.WriteString("</ul>\n")
			inTaskList = false
		}
		if inOL {
			out.WriteString("</ol>\n")
			inOL = false
		}
	}

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "```") {
			closeLists()
			if !inCode {
				lang := html.EscapeString(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
				if lang != "" {
					out.WriteString(`<pre data-lang="` + lang + `"><code>`)
				} else {
					out.WriteString("<pre><code>")
				}
				inCode = true
			} else {
				out.WriteString("</code></pre>\n")
				inCode = false
			}
			continue
		}

		if inCode {
			out.WriteString(html.EscapeString(line) + "\n")
			continue
		}

		if trimmed == "" {
			closeLists()
			continue
		}

		if trimmed == "---" || trimmed == "***" {
			closeLists()
			out.WriteString("<hr>\n")
			continue
		}

		// Headings
		if strings.HasPrefix(trimmed, "### ") {
			closeLists()
			out.WriteString("<h3>" + formatInline(strings.TrimPrefix(trimmed, "### ")) + "</h3>\n")
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			closeLists()
			out.WriteString("<h2>" + formatInline(strings.TrimPrefix(trimmed, "## ")) + "</h2>\n")
			continue
		}
		if strings.HasPrefix(trimmed, "# ") {
			closeLists()
			out.WriteString("<h1>" + formatInline(strings.TrimPrefix(trimmed, "# ")) + "</h1>\n")
			continue
		}

		// Blockquote
		if strings.HasPrefix(trimmed, "> ") {
			closeLists()
			out.WriteString("<blockquote>" + formatInline(strings.TrimPrefix(trimmed, "> ")) + "</blockquote>\n")
			continue
		}

		// Task list items (- [ ] / - [x])
		if strings.HasPrefix(trimmed, "- [ ] ") || strings.HasPrefix(trimmed, "- [x] ") || strings.HasPrefix(trimmed, "- [X] ") {
			if inUL || inOL {
				closeLists()
			}
			if !inTaskList {
				out.WriteString(`<ul class="md-tasks">` + "\n")
				inTaskList = true
			}
			checked := strings.HasPrefix(trimmed, "- [x] ") || strings.HasPrefix(trimmed, "- [X] ")
			body := formatInline(trimmed[6:])
			if checked {
				out.WriteString(`<li class="md-task done"><span class="md-check checked">&#10003;</span><span>` + body + "</span></li>\n")
			} else {
				out.WriteString(`<li class="md-task"><span class="md-check"></span><span>` + body + "</span></li>\n")
			}
			continue
		}

		// Unordered list items
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			if inTaskList || inOL {
				closeLists()
			}
			if !inUL {
				out.WriteString("<ul>\n")
				inUL = true
			}
			out.WriteString("<li>" + formatInline(trimmed[2:]) + "</li>\n")
			continue
		}

		// Ordered list items
		if m := orderedRe.FindStringSubmatch(trimmed); m != nil {
			if inUL || inTaskList {
				closeLists()
			}
			if !inOL {
				out.WriteString("<ol>\n")
				inOL = true
			}
			out.WriteString("<li>" + formatInline(m[1]) + "</li>\n")
			continue
		}

		// Metadata key: value lines at top of handoff.md
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "status:") || strings.HasPrefix(lower, "last agent:") || strings.HasPrefix(lower, "updated:") {
			closeLists()
			idx := strings.Index(trimmed, ":")
			key := html.EscapeString(strings.TrimSpace(trimmed[:idx]))
			val := html.EscapeString(strings.TrimSpace(trimmed[idx+1:]))
			out.WriteString(`<div class="md-meta-line"><span class="md-meta-key">` + key + `</span><span class="md-meta-val">` + val + `</span></div>` + "\n")
			continue
		}

		// Normal paragraph
		closeLists()
		out.WriteString("<p>" + formatInline(trimmed) + "</p>\n")
	}

	if inCode {
		out.WriteString("</code></pre>\n")
	}
	closeLists()
	return out.String()
}

func formatInline(s string) string {
	escaped := html.EscapeString(s)
	// Protect inline code spans from bold/italic replacement using placeholders.
	var codeSpans []string
	escaped = inlineCodeRe.ReplaceAllStringFunc(escaped, func(m string) string {
		inner := m[1 : len(m)-1]
		idx := len(codeSpans)
		codeSpans = append(codeSpans, "<code>"+inner+"</code>")
		return "\x00CODE" + string(rune('0'+idx)) + "\x00"
	})
	escaped = linkRe.ReplaceAllString(escaped, `<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>`)
	escaped = boldRe.ReplaceAllString(escaped, "<strong>$1</strong>")
	escaped = italicRe.ReplaceAllString(escaped, "<em>$1</em>")
	for i, span := range codeSpans {
		escaped = strings.ReplaceAll(escaped, "\x00CODE"+string(rune('0'+i))+"\x00", span)
	}
	return escaped
}
