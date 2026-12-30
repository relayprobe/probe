package probe

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanText(t *testing.T) {
	cases := []struct {
		in, want string
		max      int
	}{
		{"Unauthorized", "Unauthorized", 127},
		{"bad\x1b[31m red\x1b[0m", "bad[31m red[0m", 127},
		{"evil\u202Etxt.exe", "eviltxt.exe", 127},
		{"a\u2066b\u2069c\u200Fd\u061Ce", "abcde", 127},
		{"line\r\nbreak\ttab\x00nul\x7fdel", "linebreaktabnuldel", 127},
		{"c1\u0085\u009bx", "c1x", 127},
		{"bad\xff\xfeutf8", "badutf8", 127},
		{"héllo wörld 🙂", "héllo wörld 🙂", 127},
		{"🙂🙂🙂🙂", "🙂🙂", 2},
		{"unlimited", "unlimited", 0},
		{"a\u2028b\u2029c", "abc", 127},
		{"z\u200Bw\u200Cn\u200Dj\uFEFFb", "zwnjb", 127},
		{"tag\U000E0001\U000E0041\U000E007Fs", "tags", 127},
	}
	for _, tc := range cases {
		if got := CleanText(tc.in, tc.max); got != tc.want {
			t.Errorf("CleanText(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
	long := CleanText(strings.Repeat("é", 500), 127)
	if n := utf8.RuneCountInString(long); n != 127 || !utf8.ValidString(long) {
		t.Errorf("long reason: %d runes, valid %v", n, utf8.ValidString(long))
	}
}
