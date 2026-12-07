package utils

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/viper"
)

// NoteEnv is the environment variable a client sends, with SendEnv or SetEnv,
// to set the note of its connection.
const NoteEnv = "SISH_NOTE"

// NoteMaxLength returns the most characters a client note may have. 0 or
// less means notes are turned off.
func NoteMaxLength() int {
	return viper.GetInt("client-note-max-length")
}

// CleanNote turns the note a client sent into text the admin console can
// show. The escapes \n, \t and \\ are expanded so a note can span lines even
// where a real line break can't be passed, line breaks become \n, other
// control and bidirectional formatting characters are dropped, invalid UTF-8
// is replaced, and surrounding space is trimmed. A note longer than maxLen
// characters is cut to maxLen and cut is true. maxLen 0 or less keeps it whole.
func CleanNote(raw string, maxLen int) (note string, cut bool) {
	runes := []rune(strings.ToValidUTF8(raw, string(utf8.RuneError)))

	var b strings.Builder
	b.Grow(len(raw))

	for i := 0; i < len(runes); i++ {
		r := runes[i]

		if r == '\\' && i+1 < len(runes) {
			expanded := true
			switch runes[i+1] {
			case 'n':
				b.WriteRune('\n')
			case 't':
				b.WriteRune('\t')
			case '\\':
				b.WriteRune('\\')
			default:
				expanded = false
			}

			if expanded {
				i++
				continue
			}
		}

		if r == '\r' {
			if i+1 < len(runes) && runes[i+1] == '\n' {
				continue
			}
			r = '\n'
		}

		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			continue
		}

		b.WriteRune(r)
	}

	note = strings.TrimSpace(b.String())

	if maxLen > 0 && utf8.RuneCountInString(note) > maxLen {
		note = strings.TrimSpace(string([]rune(note)[:maxLen]))
		cut = true
	}

	return note, cut
}
