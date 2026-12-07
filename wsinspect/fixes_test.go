package wsinspect

import (
	"strings"
	"testing"
)

// B-12: with a limit of 0 nothing of a message is kept, so compressed
// messages aren't decoded either. They are counted at their compressed size.
func TestParserLimitZeroSkipsDecoding(t *testing.T) {
	c := &compressor{takeover: true}
	msg := []byte(strings.Repeat("sish tunnels to localhost. ", 40))
	compressed := c.compress(t, msg)

	var data []byte
	data = append(data, frame(true, OpText, true, testMask, compressed)...)
	data = append(data, frame(true, OpText, false, testMask, []byte("plain"))...)

	msgs := feedAll(newParser(0, newInflater(true)), data, 7)
	if len(msgs) != 2 {
		t.Fatalf("got %d messages", len(msgs))
	}

	first := msgs[0]
	if !first.Compressed || !first.Undecoded || len(first.Payload) != 0 || first.Size != int64(len(compressed)) {
		t.Errorf("compressed message: compressed=%v undecoded=%v payload=%q size=%d", first.Compressed, first.Undecoded, first.Payload, first.Size)
	}

	if second := msgs[1]; len(second.Payload) != 0 || second.Size != 5 || !second.Truncated {
		t.Errorf("plain message: payload=%q size=%d truncated=%v", second.Payload, second.Size, second.Truncated)
	}
}
