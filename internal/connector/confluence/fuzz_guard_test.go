package confluence

import (
	"encoding/json"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// A comment or a child page goes on only for the page that was approved, which is current and in a listed space.
func FuzzGuard(f *testing.F) {
	f.Add(`{"id":"12345","spaceId":"1000001","status":"current"}`, "12345", false)
	f.Add(`{"id":"12345","spaceId":"1000009","status":"current"}`, "12345", false)
	f.Add(`{"id":"12345","spaceId":"1000001","status":"trashed"}`, "12345", false)
	f.Add(`{"id":"12345","spaceId":"1000001","status":"Current"}`, "12345", false)
	f.Add(`{"id":"12345","id":"9","spaceId":"1000001","status":"current"}`, "12345", false)
	f.Add(`{"id":"1000001","key":"ENG"}`, "", true)
	f.Add(`{"id":"1000002","key":"ENG"}`, "", true)
	f.Fuzz(func(t *testing.T, answer, page string, creating bool) {
		c := conn()
		name, arguments := "comment_page", `{"page_id":`+asJSON(page)+`,"body":"Hi."}`
		if creating {
			name, arguments = "create_page", `{"space":"ENG","title":"t","body":"b"}`
		}
		tool := tools(t, c)[name]
		value, err := tool.Info().Args.Parse([]byte(arguments), 1<<16)
		if err != nil {
			return
		}
		e, err := tool.Render(value, c)
		if err != nil {
			return
		}
		g, ok := tool.(connector.Guarded)
		if !ok {
			t.Fatalf("%s has no guard", name)
		}
		if g.Admit(reply(200, answer), e, c) != nil {
			return
		}
		var read struct{ ID, Key, SpaceID, Status string }
		if json.Unmarshal([]byte(answer), &read) != nil {
			t.Fatalf("%q was admitted and is not JSON", answer)
		}
		if creating {
			if read.ID != "1000001" || read.Key != "ENG" {
				t.Fatalf("a page was created in %q (%q)", read.Key, read.ID)
			}
			return
		}
		if read.ID != page || read.Status != "current" || (read.SpaceID != "1000001" && read.SpaceID != "1000002" && read.SpaceID != "1000003") {
			t.Fatalf("%q was admitted for %q", answer, page)
		}
	})
}

func asJSON(s string) string {
	out, _ := json.Marshal(s)
	return string(out)
}
