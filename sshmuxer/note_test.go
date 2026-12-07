package sshmuxer

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/antoniomika/sish/utils"
	"github.com/gin-gonic/gin"
)

// note= takes the rest of the command, and only where an option could start.
func TestSplitNote(t *testing.T) {
	tests := []struct {
		command string
		options string
		note    string
		ok      bool
	}{
		{command: "note=Nave Archimede", options: "", note: "Nave Archimede", ok: true},
		{command: "tcp-alias=true note=a  b c", options: "tcp-alias=true ", note: "a  b c", ok: true},
		{command: "note=x deadline=1s", options: "", note: "x deadline=1s", ok: true},
		{command: "note=", options: "", note: "", ok: true},
		{command: "  note=x", options: "  ", note: "x", ok: true},
		{command: "a=1\tnote=x", options: "a=1\t", note: "x", ok: true},
		{command: "a=1\u00a0note=x", options: "a=1\u00a0", note: "x", ok: true},
		{command: "note=a note=b", options: "", note: "a note=b", ok: true},
		{command: "denote=x", options: "denote=x", ok: false},
		{command: "x=note=y", options: "x=note=y", ok: false},
		{command: "note", options: "note", ok: false},
		{command: "tcp-alias=true", options: "tcp-alias=true", ok: false},
		{command: "", options: "", ok: false},
	}

	for _, tt := range tests {
		options, note, ok := splitNote(tt.command)
		if options != tt.options || note != tt.note || ok != tt.ok {
			t.Errorf("splitNote(%q) = %q, %q, %t; want %q, %q, %t", tt.command, options, note, ok, tt.options, tt.note, tt.ok)
		}
	}
}

// onlyConnection waits for the state to hold exactly one connection and returns it.
func onlyConnection(t *testing.T, state *utils.State) *utils.SSHConnection {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var conns []*utils.SSHConnection
		state.SSHConnections.Range(func(_ string, conn *utils.SSHConnection) bool {
			conns = append(conns, conn)
			return true
		})

		if len(conns) == 1 {
			return conns[0]
		}

		if time.Now().After(deadline) {
			t.Fatalf("expected one connection, got %d", len(conns))
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// waitNote waits for the only connection's note to be want.
func waitNote(t *testing.T, state *utils.State, want string) utils.SessionOptions {
	t.Helper()

	conn := onlyConnection(t, state)

	deadline := time.Now().Add(5 * time.Second)
	for {
		opts := conn.Options()
		if opts.Note == want {
			return opts
		}

		if time.Now().After(deadline) {
			t.Fatalf("note is %q, want %q", opts.Note, want)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// jsonRecords reads the session's JSON log records until it ends.
func jsonRecords(t *testing.T, out io.Reader) <-chan map[string]any {
	t.Helper()

	records := make(chan map[string]any)
	go func() {
		defer close(records)

		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			var record map[string]any
			if json.Unmarshal(scanner.Bytes(), &record) == nil {
				records <- record
			}
		}
	}()

	return records
}

// nextRecords collects the msg (and option) of records until one matches last.
func nextRecords(t *testing.T, records <-chan map[string]any, last string) ([]string, map[string]any) {
	t.Helper()

	var got []string
	for {
		select {
		case record, ok := <-records:
			if !ok {
				t.Fatalf("session ended after %v", got)
			}

			msg, _ := record["msg"].(string)
			if option, ok := record["option"].(string); ok {
				msg += " " + option
			}
			got = append(got, msg)

			if msg == last {
				return got, record
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out after %v", got)
		}
	}
}

// A client sets its note with SISH_NOTE (ssh -o SendEnv=SISH_NOTE), and other
// variables are still refused.
func TestNoteFromEnv(t *testing.T) {
	addr, state := startTestServerWithState(t)

	session, err := dialTestServer(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Setenv("LANG", "C.UTF-8"); err == nil {
		t.Error("LANG was accepted")
	}
	if err := session.Setenv(utils.NoteEnv, `Nave Archimede\nponte`); err != nil {
		t.Fatalf("%s was refused: %v", utils.NoteEnv, err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	waitNote(t, state, "Nave Archimede\nponte")
}

// note= takes the rest of the command: the words after it are part of the
// note and never options, while the options before it still apply.
func TestNoteFromExec(t *testing.T) {
	addr, state := startTestServerWithState(t)

	session, err := dialTestServer(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Start("local-forward=true note=Nave  Archimede deadline=1s auto-close=true"); err != nil {
		t.Fatal(err)
	}

	opts := waitNote(t, state, "Nave  Archimede deadline=1s auto-close=true")
	if !opts.LocalForward {
		t.Error("the option before note= was not applied")
	}
	if opts.Deadline != nil || opts.AutoClose {
		t.Error("words of the note were taken as options")
	}
}

// A note given with note= replaces one sent with SISH_NOTE, and an empty
// note= clears it.
func TestNoteExecOverridesEnv(t *testing.T) {
	for _, tt := range []struct {
		command string
		note    string
	}{
		{command: "note=from exec", note: "from exec"},
		{command: "note=", note: ""},
		{command: "auto-close=false", note: "from env"},
	} {
		addr, state := startTestServerWithState(t)

		session, err := dialTestServer(t, addr).NewSession()
		if err != nil {
			t.Fatal(err)
		}

		if err := session.Setenv(utils.NoteEnv, "from env"); err != nil {
			t.Fatal(err)
		}
		if err := session.Start(tt.command); err != nil {
			t.Fatal(err)
		}

		waitNote(t, state, tt.note)
	}
}

// The client is told the note it set, in JSON if it asked for it, after the
// welcome message and its other options.
func TestNoteMessagesJSON(t *testing.T) {
	session, err := dialTestServer(t, startTestServer(t)).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Setenv(utils.NoteEnv, `riga 1\nriga 2`); err != nil {
		t.Fatal(err)
	}
	if err := session.Start("log-format=json"); err != nil {
		t.Fatal(err)
	}

	got, record := nextRecords(t, jsonRecords(t, out), "option set note")

	expected := []string{"welcome", "option set log-format", "option set note"}
	if !slices.Equal(got, expected) {
		t.Errorf("expected records %v, got %v", expected, got)
	}
	if record["value"] != "riga 1\nriga 2" {
		t.Errorf("note record has value %q", record["value"])
	}
}

// On a terminal the note is shown on one line, its line breaks escaped.
func TestNoteMessageText(t *testing.T) {
	session, err := dialTestServer(t, startTestServer(t)).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Setenv(utils.NoteEnv, "riga 1\nriga 2"); err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	lines := make(chan string)
	go func() {
		defer close(lines)

		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			lines <- strings.TrimRight(scanner.Text(), "\r")
		}
	}()

	for {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("session ended before the note message")
			}

			if strings.HasPrefix(line, "Note for connection") {
				if line != `Note for connection set to: riga 1\nriga 2` {
					t.Errorf("unexpected note message %q", line)
				}
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the note message")
		}
	}
}

// A note over client-note-max-length is cut, and the client is warned.
func TestNoteCut(t *testing.T) {
	addr, state := startTestServerWithState(t)

	session, err := dialTestServer(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}

	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Setenv(utils.NoteEnv, strings.Repeat("x", 100)); err != nil {
		t.Fatal(err)
	}
	if err := session.Start("log-format=json"); err != nil {
		t.Fatal(err)
	}

	got, _ := nextRecords(t, jsonRecords(t, out), "option set note")
	if !slices.Contains(got, "note cut note") {
		t.Errorf("no warning that the note was cut in %v", got)
	}

	waitNote(t, state, strings.Repeat("x", 64))
}

// With notes turned off a note is ignored and the stored one is left alone.
func TestNoteIgnoredWhenOff(t *testing.T) {
	addr, state := startTestServerWithState(t)
	dialTestServer(t, addr)
	conn := onlyConnection(t, state)

	for _, maxLen := range []int{0, -1} {
		opts := utils.SessionOptions{Note: "old"}

		result := applyNote(conn, &opts, "new", "env", maxLen)
		if !result.ignored || result.set {
			t.Errorf("maxLen %d: result %+v, want ignored", maxLen, result)
		}
		if opts.Note != "old" {
			t.Errorf("maxLen %d: note changed to %q", maxLen, opts.Note)
		}
	}
}

// Without SISH_NOTE or note= a connection has no note.
func TestNoNote(t *testing.T) {
	addr, state := startTestServerWithState(t)

	session, err := dialTestServer(t, addr).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start("auto-close=false"); err != nil {
		t.Fatal(err)
	}

	waitNote(t, state, "")
}

// The admin console's client list carries the note.
func TestNoteInAdminClients(t *testing.T) {
	addr, state := startTestServerWithState(t)

	client := dialTestServer(t, addr)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Setenv(utils.NoteEnv, "<b>Nave</b>\nponte"); err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	listener, err := client.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	waitNote(t, state, "<b>Nave</b>\nponte")

	console := utils.NewWebConsole()
	console.State = state

	rec := httptest.NewRecorder()
	g, _ := gin.CreateTestContext(rec)
	console.HandleClients("", g)

	var body struct {
		Clients map[string]struct {
			Note string `json:"note"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}

	if len(body.Clients) != 1 {
		t.Fatalf("expected one client, got %s", rec.Body.String())
	}
	for _, c := range body.Clients {
		if c.Note != "<b>Nave</b>\nponte" {
			t.Errorf("client note is %q", c.Note)
		}
	}
}
