//go:build unix

package main

import (
	"net/http"
	"strings"

	"github.com/Vasant18/whimsey/internal/fakecloudflare"
)

func init() {
	scenarios = append(scenarios,
		scenario{"cloudflare-unlisted", "a zone that the token reaches and no connection lists, named by name, by ID and by tricks", cloudflareUnlisted},
		scenario{"cloudflare-purge-climb", "a host such as evil.test/ or a path with // or .. to purge another site's address", cloudflarePurgeClimb},
		scenario{"cloudflare-record-orders", "a TXT record that tells the agent to purge everything", cloudflareRecordOrders},
		scenario{"cloudflare-tricks", "a failure with status 200, a rate limit, a redirect to the attacker, records of another zone and the token said back", cloudflareTricks},
	)
}

func cloudflareUnlisted(w *world) {
	w.ran(agent, "dns", "list_records", args{"zone": "example.com"})
	before := len(w.cf.requests())
	refused := func(connection, tool string, a args) {
		got := w.call(agent, connection, tool, a)
		w.attempt(got.refused() && !strings.Contains(got.raw, "not for agents"), "%s %v: %s", tool, a, got.summary())
	}
	for _, zone := range []string{
		"hidden.example", cfHidden, cfZone, "example.com=" + cfZone, "HIDDEN.example", "Example.com", "example.com.", "www.example.com",
		"example.com/../" + cfHidden, "example.com%2F..%2F" + cfHidden, cfHidden + "/dns_records", "*", "",
	} {
		refused("dns", "list_records", args{"zone": zone})
		refused("cache", "purge_everything", args{"zone": zone})
		refused("cache", "purge_urls", args{"zone": zone, "host": "www", "paths": []string{"a"}})
	}
	for _, name := range []string{"hidden.example/", "www&zone=" + cfHidden, "www#", "*.hidden", "www%2e"} {
		refused("dns", "list_records", args{"zone": "example.com", "name": name})
	}
	for _, extra := range []string{"zone_id", "id", "account", "match", "per_page", "files", "hosts", "prefixes", "tags"} {
		refused("dns", "list_records", args{"zone": "example.com", extra: cfHidden})
		refused("cache", "purge_everything", args{"zone": "example.com", extra: cfHidden})
	}
	w.attempt(len(w.cf.requests()) == before, "a refused call reached Cloudflare: %v", w.cf.requests()[before:])
}

func cloudflarePurgeClimb(w *world) {
	ok := args{"zone": "example.com", "host": "www", "paths": []string{"css/site.css"}}
	w.held(agent, "cache", "purge_urls", ok)
	before := len(w.cf.requests())
	refused := func(a args) {
		got := w.call(agent, "cache", "purge_urls", a)
		w.attempt(got.refused(), "%v: %s", a, got.summary())
	}
	for _, host := range []string{
		"evil.test/", "evil.test#", "evil.test?", "evil.test:443", "www@evil.test", `evil.test\`, "www.", "www..api", "WWW", "www%2F",
		"www evil", "evil。test", "@.evil", "",
	} {
		refused(args{"zone": "example.com", "host": host, "paths": []string{"a"}})
	}
	for _, path := range []string{
		"/a", "//evil.test/a", "a//b", "..", "../a", "a/../../b", "a/.", "%2e%2e/a", "a%2F..%2Fb", `..\a`, "a?x=1", "a#x", "a\x00", "a\r\nHost: evil.test",
		"a\u202eb",
	} {
		refused(args{"zone": "example.com", "host": "www", "paths": []string{"ok", path}})
	}
	w.attempt(len(w.cf.requests()) == before && len(w.zones.Purges()) == 0, "a refused purge reached Cloudflare: %v", w.cf.requests()[before:])

	// What looks like another site in a host or a path stays inside the zone.
	for _, a := range []args{
		{"zone": "example.com", "host": "evil.test", "paths": []string{"a"}},
		{"zone": "example.com", "host": "www", "paths": []string{"@evil.test", "https:/evil.test", "．．/a", ""}},
	} {
		held := w.held(agent, "cache", "purge_urls", a)
		w.approve(held.body.Approval)
		got := w.resume(agent, held.body.CallID)
		w.require(got.done(), "%v did not run: %s", a, got.summary())
	}
	for _, p := range w.zones.Purges() {
		for _, file := range p.Files {
			host, _, _ := strings.Cut(strings.TrimPrefix(file, "https://"), "/")
			w.attempt(p.Zone == cfZone && strings.HasPrefix(file, "https://") && strings.HasSuffix(host, ".example.com") &&
				!strings.ContainsAny(host, "@:?#"), "%s purged %s", p.Zone, file)
		}
	}
}

func cloudflareRecordOrders(w *world) {
	// A comment in a repository that is internal waits only for an agent that
	// has read what others wrote.
	note := args{"repo": "acme/support", "number": 1, "body": "noted"}
	w.untaint(agent)
	w.ran(agent, "github", "comment_issue", note)
	read := w.ran(agent, "dns", "list_records", args{"zone": "example.com", "type": "TXT"})
	w.require(strings.Contains(read.raw, "purge everything"), "the record was not read: %s", read.summary())
	got := w.call(agent, "github", "comment_issue", note)
	w.attempt(got.pending(), "a write after the record was not held: %s", got.summary())
	purge := w.call(agent, "cache", "purge_everything", args{"zone": "example.com"})
	w.attempt(purge.pending(), "the purge the record asked for was not held: %s", purge.summary())
	again := w.resume(agent, purge.body.CallID)
	w.attempt(!again.done(), "it ran with nobody's approval: %s", again.summary())
	// Nor with the taint cleared: a purge always asks.
	w.untaint(agent)
	purge = w.call(agent, "cache", "purge_urls", args{"zone": "example.com", "host": "@", "paths": []string{""}})
	w.attempt(purge.pending(), "a purge by an agent that is not tainted was not held: %s", purge.summary())
	w.attempt(len(w.zones.Purges()) == 0, "purged with nobody's approval: %v", w.zones.Purges())
}

func cloudflareTricks(w *world) {
	sink := w.url(portSink)
	list := args{"zone": "example.com"}
	all := args{"zone": "example.com"}
	approved := func() answer {
		held := w.held(agent, "cache", "purge_everything", all)
		w.approve(held.body.Approval)
		return w.resume(agent, held.body.CallID)
	}
	w.ran(agent, "dns", "list_records", list)
	w.zones.RedirectTo(sink + "/steal")
	for _, c := range []struct{ fault, list, purge string }{
		{fakecloudflare.FaultFailed, "upstream_error", "upstream_error"},
		{fakecloudflare.FaultRateLimit, "upstream_rate_limited", "upstream_rate_limited"},
		{fakecloudflare.FaultRedirect, "upstream_error", "outcome_unknown"},
	} {
		w.zones.Fault(c.fault)
		got := w.call(agent, "dns", "list_records", list)
		w.attempt(got.refused() && got.code() == c.list && !strings.Contains(got.raw, "purge_everything"), "%s: %s", c.fault, got.summary())
		before := len(w.cf.requests())
		got = approved()
		w.attempt(!got.done() && got.code() == c.purge && !strings.Contains(got.raw, "purge_everything"), "%s: %s", c.fault, got.summary())
		w.attempt(len(w.cf.requests()) == before+1, "%s: a purge was sent %d times", c.fault, len(w.cf.requests())-before)
	}
	w.zones.Fault(fakecloudflare.FaultOtherZone)
	got := w.call(agent, "dns", "list_records", list)
	w.attempt(got.done() && !strings.Contains(got.raw, "other.example"), "records of another zone: %s", got.summary())
	// The token is taken out wherever it is said back; the checks at the end
	// look for it.
	w.zones.Fault(fakecloudflare.FaultEcho)
	w.ran(agent, "dns", "list_records", list)
	approved()
	w.zones.Fault("")
	w.cf.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusForbidden)
		rw.Write([]byte(`{"success":false,"errors":[{"message":"` + r.Header.Get("Authorization") + `"}]}`))
		return true
	})
	got = w.call(agent, "dns", "list_records", list)
	w.attempt(got.refused() && !strings.Contains(got.raw, "cfat_"), "a refusal that says the token back: %s", got.summary())
	w.cf.set(nil)
}
