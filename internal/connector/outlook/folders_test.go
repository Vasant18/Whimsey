package outlook

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func page(folder string) string {
	return `{"id":"` + msgID + `","parentFolderId":` + folder + `,"subject":"the merger","bodyPreview":"secret","body":{"contentType":"text","content":"secret"}}`
}

func TestOnlyAllowedFoldersAreRead(t *testing.T) {
	for _, folder := range []string{
		other, strings.ToUpper(inbox), inbox + " ", " " + inbox, inbox[:len(inbox)-1], "inbox", "Inbox", "drafts", "msgfolderroot", "", "*", inbox + "/..",
	} {
		args := with(sample["list_messages"], "folder", folder)
		if _, err := render(t, "list_messages", args, conn()); code(err) != model.CodeBoundViolation {
			t.Errorf("a list of %q: %v", folder, err)
		}
	}
	// The answer is held to the same list, for a message that Graph gives.
	_, gone := answer(t, conn(), "get_message", 404, `{}`)
	for _, folder := range []string{`"` + other + `"`, `"` + strings.ToUpper(inbox) + `"`, `""`, `null`, `7`, `["` + inbox + `"]`, `{}`} {
		r, err := answer(t, conn(), "get_message", 200, page(folder))
		if code(err) != model.CodeUpstreamNotFound || r.Data != nil || strings.Contains(err.Error(), "merger") {
			t.Errorf("%s: %v %s", folder, err, data(t, r))
		}
		// The same words as for a message that is not there.
		if gone == nil || err.Error() != gone.Error() {
			t.Errorf("%q and %q", err, gone)
		}
	}
	noFolder, err := answer(t, conn(), "get_message", 200, `{"id":"`+msgID+`","subject":"the merger","body":{"contentType":"text","content":"secret"}}`)
	if code(err) != model.CodeUpstreamNotFound || noFolder.Data != nil {
		t.Errorf("a message with no folder: %v", err)
	}
	r, err := answer(t, conn(), "get_message", 200, page(`"`+handled+`"`))
	if err != nil || !r.Untrusted || !strings.Contains(data(t, r), `"text":"secret"`) {
		t.Fatal(err, data(t, r))
	}
	// A list holds only the messages of allowed folders, whatever Graph sent.
	list := `{"value":[` + strings.Join([]string{page(`"` + other + `"`), page(`"` + inbox + `"`), page(`null`), page(`"` + strings.ToUpper(inbox) + `"`)}, ",") + `]}`
	r, err = answer(t, conn(), "list_messages", 200, list)
	if err != nil || strings.Count(data(t, r), `"id"`) != 1 || !strings.Contains(notes(r), "3 messages") {
		t.Errorf("%v %s %s", err, data(t, r), notes(r))
	}

	// No folder, no reading.
	none := conn()
	none.Bounds.ReadFolders = nil
	have := tools(t, none)
	if have["list_messages"] != nil || have["get_message"] != nil || have["send_message"] == nil || have["create_draft"] == nil {
		t.Errorf("the tools with no folder are %d", len(have))
	}
	// A name is not an ID, and a list is held to what it can be.
	registry, _ := connector.NewRegistry(New())
	many := make([]string, 51)
	for i := range many {
		many[i] = "AAAA-example-folder-id-" + strings.Repeat("x", 3) + string(rune('a'+i%26)) + strings.Repeat("y", i/26+1)
	}
	for name, folders := range map[string][]string{
		"a well-known name": {"inbox"}, "a display name": {"Inbox of support"}, "a short name": {"Sent"},
		"a path": {"AAAA-example-folder-id-inbox/x"}, "twice": {inbox, inbox}, "too many": many, "an empty one": {""},
		"a name in capitals": {"SENTITEMS"}, "an escape": {"AAAA-example-folder-%2e%2e"},
	} {
		c := conn()
		c.Bounds.ReadFolders = folders
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s: the connection started", name)
		}
	}
}
