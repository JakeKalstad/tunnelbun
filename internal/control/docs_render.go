package control

// A deliberately small renderer for the checked-in handbook's Markdown
// subset. Never use this with user-provided Markdown. Raw HTML is escaped,
// links are allowlisted, and code is presented as inert, selectable text.
import (
	"fmt"
	"html"
	"html/template"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var docInline = regexp.MustCompile("!\\[([^\\]]+)\\]\\(([^)]+)\\)|\\[([^\\]]+)\\]\\(([^)]+)\\)|`([^`]+)`|\\*\\*([^*]+)\\*\\*")
var docList = regexp.MustCompile(`^(?:([0-9]+)\. |([-*]) )(.*)$`)
var docDivider = regexp.MustCompile(`^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$`)

func docSlug(s string) string {
	var out strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			out.WriteRune(r)
		} else if r == ' ' {
			out.WriteByte('-')
		}
	}
	return strings.Trim(out.String(), "-")
}

func docHref(target string) (string, bool) {
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.RawQuery != "" {
		return "", false
	}
	if u.Scheme == "https" && u.Host != "" {
		return u.String(), true
	}
	if u.Scheme != "" || u.Host != "" {
		return "", false
	}
	if u.Path == "" && u.Fragment != "" {
		return "#" + u.Fragment, true
	}
	if u.Path == "README.md" {
		return "/docs", true
	}
	if t, ok := docByFile(u.Path); ok {
		out := "/docs/" + t.ID
		if u.Fragment != "" {
			out += "#" + u.Fragment
		}
		return out, true
	}
	return "", false
}

func inlineDoc(text string) string {
	var b strings.Builder
	last := 0
	for _, m := range docInline.FindAllStringSubmatchIndex(text, -1) {
		b.WriteString(html.EscapeString(text[last:m[0]]))
		g := func(i int) string {
			if m[2*i] < 0 {
				return ""
			}
			return text[m[2*i]:m[2*i+1]]
		}
		switch {
		case m[2] >= 0:
			alt, target := g(1), g(2)
			if strings.HasPrefix(target, "assets/screenshots/") {
				name := strings.TrimPrefix(target, "assets/screenshots/")
				if !strings.ContainsAny(name, "/\\?#") && strings.HasSuffix(name, ".png") {
					fmt.Fprintf(&b, `<figure class="guide-figure"><a href="/docs/images/%s"><img src="/docs/images/%s" alt="%s" loading="lazy" width="1440" height="1050"></a><figcaption>%s — open image to enlarge.</figcaption></figure>`, html.EscapeString(name), html.EscapeString(name), html.EscapeString(alt), html.EscapeString(alt))
				} else {
					b.WriteString(html.EscapeString(alt))
				}
			} else {
				b.WriteString(html.EscapeString(alt))
			}
		case m[6] >= 0:
			label, target := g(3), g(4)
			if href, ok := docHref(target); ok {
				fmt.Fprintf(&b, `<a href="%s">%s</a>`, html.EscapeString(href), html.EscapeString(label))
			} else {
				b.WriteString(html.EscapeString(label))
			}
		case m[10] >= 0:
			fmt.Fprintf(&b, "<code>%s</code>", html.EscapeString(g(5)))
		case m[12] >= 0:
			fmt.Fprintf(&b, "<strong>%s</strong>", inlineDoc(g(6)))
		}
		last = m[1]
	}
	b.WriteString(html.EscapeString(text[last:]))
	return b.String()
}

type docSection struct{ ID, Title, Text string }

func docSections(raw string) []docSection {
	var sections []docSection
	inCode := false
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "```") {
			inCode = !inCode
			continue
		}
		if !inCode && (strings.HasPrefix(line, "## ") || strings.HasPrefix(line, "### ")) {
			title := strings.TrimLeft(line, "# ")
			sections = append(sections, docSection{ID: docSlug(title), Title: title})
		} else if len(sections) > 0 {
			sections[len(sections)-1].Text += "\n" + line
		}
	}
	return sections
}

func renderDoc(raw string) (template.HTML, []docHeading, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var b strings.Builder
	var headings []docHeading
	seen := map[string]bool{}
	var para []string
	flush := func() {
		if len(para) > 0 {
			p := strings.Join(para, " ")
			fmt.Fprintf(&b, "<p>%s</p>\n", inlineDoc(p))
			para = nil
		}
	}
	for i := 0; i < len(lines); {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			flush()
			i++
			continue
		}
		if strings.HasPrefix(line, "# ") {
			flush()
			i++
			continue
		}
		if strings.HasPrefix(line, "[Handbook](") || strings.HasPrefix(line, "[Agents](") {
			flush()
			i++
			continue
		}
		if strings.HasPrefix(line, "```") {
			flush()
			start := i + 1
			i++
			for i < len(lines) && lines[i] != "```" {
				i++
			}
			if i == len(lines) {
				return "", nil, fmt.Errorf("unclosed documentation fence")
			}
			code := strings.Join(lines[start:i], "\n")
			rows := i - start + 1
			if rows < 3 {
				rows = 3
			}
			if rows > 14 {
				rows = 14
			}
			fmt.Fprintf(&b, `<div class="guide-code"><textarea class="copy-command" readonly spellcheck="false" aria-label="Copyable command or configuration" rows="%d">%s</textarea></div>`+"\n", rows, html.EscapeString(code))
			i++
			continue
		}
		if strings.HasPrefix(line, "## ") || strings.HasPrefix(line, "### ") {
			flush()
			title := strings.TrimLeft(line, "# ")
			id := docSlug(title)
			if id == "" || seen[id] {
				return "", nil, fmt.Errorf("duplicate or empty heading %s", title)
			}
			seen[id] = true
			level := 2
			if strings.HasPrefix(line, "### ") {
				level = 3
			}
			if level == 2 {
				headings = append(headings, docHeading{ID: id, Title: title})
			}
			fmt.Fprintf(&b, `<h%d id="%s">%s</h%d>`+"\n", level, html.EscapeString(id), inlineDoc(title), level)
			i++
			continue
		}
		if strings.HasPrefix(line, "![") {
			flush()
			b.WriteString(inlineDoc(line))
			b.WriteByte('\n')
			i++
			continue
		}
		if i+1 < len(lines) && strings.HasPrefix(line, "|") && docDivider.MatchString(lines[i+1]) {
			flush()
			b.WriteString(`<div class="guide-table" tabindex="0" role="region" aria-label="Scrollable guide table"><table><thead><tr>`)
			cells := func(l string) []string { return strings.Split(strings.Trim(strings.TrimSpace(l), "|"), "|") }
			for _, c := range cells(line) {
				fmt.Fprintf(&b, "<th scope=\"col\">%s</th>", inlineDoc(strings.TrimSpace(c)))
			}
			b.WriteString("</tr></thead><tbody>")
			i += 2
			for i < len(lines) && strings.HasPrefix(lines[i], "|") {
				b.WriteString("<tr>")
				for _, c := range cells(lines[i]) {
					fmt.Fprintf(&b, "<td>%s</td>", inlineDoc(strings.TrimSpace(c)))
				}
				b.WriteString("</tr>")
				i++
			}
			b.WriteString("</tbody></table></div>\n")
			continue
		}
		if m := docList.FindStringSubmatch(line); m != nil {
			flush()
			tag := "ul"
			if m[1] != "" {
				tag = "ol"
			}
			fmt.Fprintf(&b, "<%s>\n", tag)
			for i < len(lines) {
				m = docList.FindStringSubmatch(lines[i])
				if m == nil || (m[1] != "") != (tag == "ol") {
					break
				}
				item := m[3]
				i++
				for i < len(lines) && strings.HasPrefix(lines[i], "  ") && strings.TrimSpace(lines[i]) != "" {
					item += " " + strings.TrimSpace(lines[i])
					i++
				}
				fmt.Fprintf(&b, "<li>%s</li>\n", inlineDoc(item))
			}
			fmt.Fprintf(&b, "</%s>\n", tag)
			continue
		}
		if strings.HasPrefix(line, "> ") {
			flush()
			var quote []string
			for i < len(lines) && strings.HasPrefix(lines[i], "> ") {
				quote = append(quote, strings.TrimPrefix(lines[i], "> "))
				i++
			}
			fmt.Fprintf(&b, `<aside class="guide-note">%s</aside>`+"\n", inlineDoc(strings.Join(quote, " ")))
			continue
		}
		para = append(para, line)
		i++
	}
	flush()
	// The renderer only emits fixed tags and HTML-escaped authored content;
	// template.HTML is used solely for this checked-in handbook.
	return template.HTML(b.String()), headings, nil
}
