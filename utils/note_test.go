package utils

import (
	"testing"
	"unicode/utf8"
)

// A client note is cleaned into text the admin console can show as is.
func TestCleanNote(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		maxLen int
		note   string
		cut    bool
	}{
		{name: "plain", raw: "Nave Archimede", maxLen: 1024, note: "Nave Archimede"},
		{name: "surrounding space trimmed", raw: "  \t Nave \n ", maxLen: 1024, note: "Nave"},
		{name: "inner spaces kept", raw: "a   b", maxLen: 1024, note: "a   b"},
		{name: "real line breaks kept", raw: "riga 1\nriga 2", maxLen: 1024, note: "riga 1\nriga 2"},
		{name: "escaped line break", raw: `riga 1\nriga 2`, maxLen: 1024, note: "riga 1\nriga 2"},
		{name: "escaped tab", raw: `a\tb`, maxLen: 1024, note: "a\tb"},
		{name: "escaped backslash", raw: `C:\\temp`, maxLen: 1024, note: `C:\temp`},
		{name: "escaped backslash before n", raw: `a\\nb`, maxLen: 1024, note: `a\nb`},
		{name: "unknown escape kept", raw: `a\xb`, maxLen: 1024, note: `a\xb`},
		{name: "trailing backslash kept", raw: `a\`, maxLen: 1024, note: `a\`},
		{name: "crlf normalized", raw: "a\r\nb", maxLen: 1024, note: "a\nb"},
		{name: "cr normalized", raw: "a\rb", maxLen: 1024, note: "a\nb"},
		{name: "terminal escapes dropped", raw: "\x1b[31mred\x1b[0m\x00\x07", maxLen: 1024, note: "[31mred[0m"},
		{name: "bidi overrides dropped", raw: "abc\u202edcba\u2066x\u2069", maxLen: 1024, note: "abcdcbax"},
		{name: "invalid utf8 replaced", raw: "a\xffb", maxLen: 1024, note: "a\uFFFDb"},
		{name: "only space", raw: " \n\t ", maxLen: 1024, note: ""},
		{name: "empty", raw: "", maxLen: 1024, note: ""},
		{name: "exactly max", raw: "àèìòù", maxLen: 5, note: "àèìòù"},
		{name: "cut by characters not bytes", raw: "àèìòùx", maxLen: 5, note: "àèìòù", cut: true},
		{name: "cut counts after cleaning", raw: `ab\ncd`, maxLen: 5, note: "ab\ncd"},
		{name: "cut trims the tail", raw: "abcd efgh", maxLen: 5, note: "abcd", cut: true},
		{name: "no limit", raw: "abcdefghij", maxLen: 0, note: "abcdefghij"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			note, cut := CleanNote(tt.raw, tt.maxLen)
			if note != tt.note || cut != tt.cut {
				t.Errorf("CleanNote(%q, %d) = %q, %t; want %q, %t", tt.raw, tt.maxLen, note, cut, tt.note, tt.cut)
			}
			if !utf8.ValidString(note) {
				t.Errorf("CleanNote(%q) returned invalid UTF-8 %q", tt.raw, note)
			}
		})
	}
}

// The limit comes from client-note-max-length.
func TestNoteMaxLength(t *testing.T) {
	setViper(t, map[string]any{"client-note-max-length": 300})
	if got := NoteMaxLength(); got != 300 {
		t.Errorf("NoteMaxLength() = %d, want 300", got)
	}
}
