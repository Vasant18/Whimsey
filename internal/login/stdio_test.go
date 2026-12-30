//go:build unix

package login

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

// stdioClient is a client at the other end of the standard input and output.
type stdioClient struct {
	t      testing.TB
	in     *io.PipeWriter
	lines  chan string
	done   chan error
	cancel context.CancelFunc
}

func (w *world) stdio(change ...func(*Config)) *stdioClient {
	w.t.Helper()
	w.cfg.ClientSecretFile = ""
	for _, c := range change {
		c(&w.cfg)
	}
	h := w.helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &stdioClient{t: w.t, in: inW, lines: make(chan string, 64), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		err := h.Stdio(ctx, inR, outW)
		outW.Close()
		s.done <- err
	}()
	go func() {
		r := bufio.NewReaderSize(outR, 4<<20)
		for {
			line, err := r.ReadString('\n')
			if line != "" {
				s.lines <- line
			}
			if err != nil {
				close(s.lines)
				return
			}
		}
	}()
	w.t.Cleanup(func() { cancel(); inW.Close() })
	return s
}

func (s *stdioClient) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.in, line+"\n"); err != nil {
		s.t.Fatal(err)
	}
}

func (s *stdioClient) read() string {
	s.t.Helper()
	select {
	case line, ok := <-s.lines:
		if !ok {
			s.t.Fatal("the output ended")
		}
		return line
	case <-time.After(10 * time.Second):
		s.t.Fatal("no answer")
	}
	return ""
}

func (s *stdioClient) quiet() {
	s.t.Helper()
	select {
	case line := <-s.lines:
		s.t.Fatalf("an answer that was not asked for: %q", line)
	case <-time.After(200 * time.Millisecond):
	}
}

func (s *stdioClient) finish() error {
	s.t.Helper()
	s.in.Close()
	select {
	case err := <-s.done:
		return err
	case <-time.After(10 * time.Second):
		s.t.Fatal("the helper did not stop when its input closed")
	}
	return nil
}

func idOf(t testing.TB, line string) any {
	t.Helper()
	var m struct {
		ID any `json:"id"`
	}
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("not JSON: %q", line)
	}
	return m.ID
}

func TestStdioOpensNoPortAndTakesOneLineAtATime(t *testing.T) {
	opened := 0
	old := listen
	listen = func(network, address string) (net.Listener, error) { opened++; return old(network, address) }
	defer func() { listen = old }()

	w := newWorld(t)
	s := w.stdio()
	calls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"github.get_issue","arguments":{"n":1},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`,
	}
	for i, line := range calls {
		s.send(line)
		got := s.read()
		if !strings.HasSuffix(got, "\n") || strings.Count(got, "\n") != 1 || idOf(t, got) != []any{1.0, "b", 3.0, 4.0}[i] {
			t.Errorf("answer %d: %q", i+1, got)
		}
	}
	seen := w.whimsey.Requests()
	if len(seen) != 4 {
		t.Fatalf("%d requests", len(seen))
	}
	for i, r := range seen {
		if string(r.Body) != calls[i] {
			t.Errorf("request %d: the line changed: %q", i+1, r.Body)
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Bearer == "" {
			t.Errorf("request %d: %v", i+1, r.Header)
		}
	}
	// A client of standard input sends no headers, so the helper says what the message says.
	want := []struct{ method, name, version string }{
		{"tools/list", "", "2026-07-28"}, {"tools/call", "github.get_issue", "2026-07-28"}, {"initialize", "", ""}, {"tools/list", "", "2025-11-25"},
	}
	for i, r := range seen {
		got := struct{ method, name, version string }{r.Header.Get("Mcp-Method"), r.Header.Get("Mcp-Name"), r.Header.Get("Mcp-Protocol-Version")}
		if got != want[i] {
			t.Errorf("request %d: headers %v, want %v", i+1, got, want[i])
		}
	}

	// Blank lines are nothing, a line ending with CR LF is one line, a notification has no answer.
	s.send("")
	s.send(`{"jsonrpc":"2.0","id":5,"method":"tools/list"}` + "\r")
	if idOf(t, s.read()) != 5.0 {
		t.Error("a line ended with CR LF")
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	s.quiet()
	if len(w.whimsey.Requests()) != 6 {
		t.Errorf("%d requests", len(w.whimsey.Requests()))
	}
	if err := s.finish(); err != nil {
		t.Errorf("the end of input is not an error: %v", err)
	}
	if opened != 0 {
		t.Errorf("%d ports were opened in stdio mode", opened)
	}
	if got := w.journal(); got[0].Kind != "helper.start" || got[0].Body["mode"] != "stdio" || got[0].Body["listen"] != "" ||
		got[len(got)-1].Kind != "helper.stop" || got[len(got)-1].Body["reason"] != "stdin_closed" {
		t.Errorf("journal %v", got)
	}
	validJournal(t, w.journal())
}

func TestStdioAnswersAreOneLineEach(t *testing.T) {
	w := newWorld(t)
	s := w.stdio()
	w.whimsey.Reply = func(rw http.ResponseWriter, r *loginworld.Received) bool {
		rw.Header().Set("Content-Type", "application/json")
		switch {
		case bytes.Contains(r.Body, []byte(`"id":1`)):
			rw.Write([]byte("{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"result\": {\"text\": \"a\\u2028b\\n\"}\n}\n"))
		case bytes.Contains(r.Body, []byte(`"id":2`)):
			rw.Write([]byte("not json\nsecond line"))
		case bytes.Contains(r.Body, []byte(`"id":3`)):
			rw.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{}}` + "\n" + `{"jsonrpc":"2.0","id":99,"result":{}}`))
		default:
			rw.WriteHeader(204)
		}
		return true
	}
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	got := s.read()
	if strings.Count(got, "\n") != 1 || idOf(t, got) != 1.0 {
		t.Errorf("a pretty answer: %q", got)
	}
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	got = s.read()
	if strings.Count(got, "\n") != 1 || idOf(t, got) != 2.0 || !strings.Contains(got, `"upstream_error"`) {
		t.Errorf("an answer that is not JSON: %q", got)
	}
	s.send(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	got = s.read()
	if strings.Count(got, "\n") != 1 || idOf(t, got) != 2.0+1 || !strings.Contains(got, `"upstream_error"`) {
		t.Errorf("two messages as one answer: %q", got)
	}
	s.send(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	got = s.read()
	if idOf(t, got) != 4.0 || !strings.Contains(got, `"upstream_error"`) {
		t.Errorf("an answer with no body: %q", got)
	}
	s.finish()
}

func TestStdioBoundsALineAndKeepsGoing(t *testing.T) {
	w := newWorld(t)
	s := w.stdio()
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list","pad":"` + strings.Repeat("a", 300<<10) + `"}`)
	got := s.read()
	var m struct {
		Error struct {
			Data struct {
				Error struct {
					Code model.Code `json:"code"`
				} `json:"error"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(got), &m); err != nil || m.Error.Data.Error.Code != model.CodeTooLarge || strings.Count(got, "\n") != 1 {
		t.Errorf("a line over 256 KiB: %.120s", got)
	}
	exact := `{"id":2,"pad":"` + strings.Repeat("a", 256<<10-len(`{"id":2,"pad":""}`)) + `"}`
	s.send(exact)
	if idOf(t, s.read()) != 2.0 {
		t.Error("a line of exactly 256 KiB")
	}
	s.send(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if idOf(t, s.read()) != 3.0 {
		t.Error("the next line after a long one")
	}
	if n := len(w.whimsey.Requests()); n != 2 {
		t.Errorf("%d requests: the long line reached Whimsey", n)
	}
	s.finish()
}

func TestStdioHasTheLimitsOfServe(t *testing.T) {
	w := newWorld(t)
	s := w.stdio()
	release, active := hold(w)
	defer release()
	for i := 1; i <= 8; i++ {
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, i))
	}
	waitFor(t, "eight requests at Whimsey", func() bool { return active.Load() == 8 })
	s.send(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	got := s.read()
	if idOf(t, got) != 9.0 || !strings.Contains(got, `"busy"`) {
		t.Errorf("the ninth line: %q", got)
	}
	release()
	ids := map[any]bool{}
	for range 8 {
		ids[idOf(t, s.read())] = true
	}
	if len(ids) != 8 {
		t.Errorf("answers %v", ids)
	}
	s.finish()

	// Four long polls at most.
	w = newWorld(t)
	s = w.stdio()
	release, active = hold(w)
	defer release()
	long := `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"whimsey.wait","arguments":{"call_id":"call_x","seconds":%d}}}`
	for i := 1; i <= 4; i++ {
		s.send(fmt.Sprintf(long, i, 30))
	}
	waitFor(t, "four long polls", func() bool { return active.Load() == 4 })
	s.send(fmt.Sprintf(long, 5, 30))
	if got := s.read(); idOf(t, got) != 5.0 || !strings.Contains(got, `"busy"`) {
		t.Errorf("a fifth long poll: %q", got)
	}
	release()
	for range 4 {
		s.read()
	}
	s.finish()
}

func TestStdioEndsWithItsContextAndSaysSo(t *testing.T) {
	w := newWorld(t)
	s := w.stdio()
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	s.read()
	s.cancel()
	select {
	case err := <-s.done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no stop on a signal")
	}
	got := w.journal()
	if got[len(got)-1].Body["reason"] != "signal" {
		t.Errorf("%v", got[len(got)-1])
	}
}

func TestStdioKeepsEveryAnswerWholeUnderLoad(t *testing.T) {
	w := newWorld(t)
	s := w.stdio()
	for i := 1; i <= 40; i++ {
		s.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, i))
	}
	seen := map[any]bool{}
	for range 40 {
		got := s.read()
		var m map[string]any
		if err := json.Unmarshal([]byte(got), &m); err != nil {
			t.Fatalf("a torn line: %q", got)
		}
		seen[m["id"]] = true
	}
	// Some of the forty may be answered busy, and all of them are answered.
	if len(seen) != 40 {
		t.Errorf("%d different answers", len(seen))
	}
	s.finish()
}

func TestALineOfExactlyTheLimitIsTakenAndOneMoreIsNot(t *testing.T) {
	for _, ending := range []string{"", "\n", "\r\n"} {
		for _, extra := range []int{0, 1} {
			line := strings.Repeat("x", MaxBody+extra)
			got, _ := readLine(bufio.NewReaderSize(strings.NewReader(line+ending), 4096))
			if (extra == 0) != (string(got) == line) || (extra == 1) != bytes.Equal(got, tooLargeLine) {
				t.Errorf("%d bytes and %q: %d bytes back", len(line), ending, len(got))
			}
		}
	}
}

func TestStdioAnswersCarryNoInvisibleCharacter(t *testing.T) {
	w := newWorld(t)
	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"a\u202eb\u200bc\"}}")
		return true
	}
	s := w.stdio()
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	got := s.read()
	if strings.ContainsAny(got, "\u202e\u200b") || !strings.Contains(got, `"text"`) {
		t.Errorf("%q", got)
	}
	s.finish()
}
