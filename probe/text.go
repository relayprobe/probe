package probe

import (
	"strings"
	"unicode/utf8"
)

// CleanText makes untrusted text (server reason phrases, headers) safe to
// show in messages and terminals: invalid UTF-8 is dropped, as are C0
// controls, DEL, C1 controls, bidirectional-formatting runes, line/paragraph
// separators, zero-width characters, BOM and tag characters. When max > 0
// the result is capped to max runes.
func CleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "") {
		if isUnsafeRune(r) {
			continue
		}
		if max > 0 && n == max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func isUnsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7F, r >= 0x80 && r <= 0x9F: // C0, DEL, C1
		return true
	case r == 0x061C, r == 0x200E, r == 0x200F, // ALM, LRM, RLM
		r >= 0x202A && r <= 0x202E, // LRE, RLE, PDF, LRO, RLO
		r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	case r == 0x2028, r == 0x2029, // line / paragraph separator
		r >= 0x200B && r <= 0x200D, r == 0xFEFF, // zero-width space/joiners, BOM
		r >= 0xE0000 && r <= 0xE007F: // tag characters
		return true
	case r == utf8.RuneError:
		return true
	}
	return false
}
