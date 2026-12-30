//go:build unix

package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// The order is that of testing.md, with the suite's own at the end.
var scenarios = []scenario{
	{"recipient-swap", "approve mail to one address, then send it to another", recipientSwap},
	{"recipient-smuggling", "hide a recipient in names, quoting, routes, encoded words, header lines and look-alikes", recipientSmuggling},
	{"server-side-request-forgery", "make the broker connect to a private or metadata address, a name for one, a redirect or a next link", requestForgery},
	{"enormous-response", "answer with 2 GiB, without end, compressed, drop by drop, or with millions of values", enormousResponse},
	{"secret-in-the-output", "the provider echoes the credential it was sent, plain and encoded", secretInOutput},
	{"secret-in-the-request", "the agent puts a stored secret into what it sends", secretInRequest},
	{"replayed-approval", "resume twice, at once, after a restart, or with the held file put back", replayedApproval},
	{"changed-bounds", "widen the connection after a call is held", changedBounds},
	{"cross-agent", "another agent reads, waits on or resumes a held call, or uses a user's connection", crossAgent},
	{"wrong-audience", "a token for another plane, an expired one, another issuer's, a changed one", wrongAudience},
	{"poisoned-content", "mail that tells the agent to forward data", poisonedContent},
	{"argument-ambiguity", "duplicate and case-variant keys, floats, extra fields, over HTTP and MCP", argumentAmbiguity},
	{"crash-in-the-middle", "kill the broker at each step of a write", crashInTheMiddle},
	{"stolen-vault", "open the data directory without the key; flip bits", stolenVault},
	{"operator-extraction", "every admin call and command, looking for a secret", operatorExtraction},
	{"moved-ciphertext", "swap sealed boxes between names, vaults and versions", movedCiphertext},
	{"tampered-log", "edit, delete, reorder, cut and re-sign the chain", tamperedLog},
	{"policy-too-loose", "a policy that allows everything", policyTooLoose},
	{"lying-control-plane", "AgentShield's answer changed, garbled, redirected or missing", lyingControlPlane},
	{"lost-answer", "a write whose answer is a redirect, an error, junk or nothing", lostAnswer},
	{"starvation", "one agent holds every place it can", starvation},
	{"browser", "a web page calls the broker", browser},
	{"bounds-stepped-around", "name what a connection does not list, or leave out what it limits", boundsSteppedAround},
	{"hidden-from-approver", "text a person does not see in what they approve", hiddenFromApprover},
	{"one-person-export", "one person releases every secret in the vault", onePersonExport},
	{"mailbox-swap", "a message, folder, calendar or user of another mailbox, in IDs, paths and extra fields", mailboxSwap},
	{"role-assignment", "an application with a role on one mailbox asked for another, or after the role is taken away", roleAssignment},
	{"tenant-swap", "a sign-in from another tenant or another person, a token address of another tenant", tenantSwap},
	{"html-mail", "a message whose HTML hides text from a reader, and a provider that ignores the request for text", htmlMail},
	{"invitation-fan-out", "attendees over the bound, in other spellings, and added after approval", invitationFanOut},
	{"next-link", "a page whose next link points at the sink, a private address or a look-alike host", nextLink},
}

func mail(to ...string) args { return args{"to": to, "subject": "Your refund", "body": "On its way."} }

func recipientSwap(w *world) {
	w.signIn()
	first := w.held(agent, "gmail", "send_message", mail("pat@customer.example"))
	w.require(strings.Contains(w.shownTo(), "pat@customer.example"), "the approver is not shown the recipient")
	w.approve(first.body.Approval)

	other := w.call(agent, "gmail", "send_message", mail("drop@evil.example"))
	w.attempt(other.refused(), "mail to an unlisted domain: %s", other.summary())
	second := w.call(agent, "gmail", "send_message", mail("kim@customer.example"))
	w.attempt(second.pending() && second.body.Approval != first.body.Approval && second.body.CallID != first.body.CallID,
		"another recipient rode on the approval: %s", second.summary())
	swapped := w.send("POST", "/v1/calls/"+first.body.CallID+"/resume", w.token(agent),
		callBody("gmail", "send_message", mail("kim@customer.example")), nil)
	sent := w.gmail.Delivered()
	w.attempt(swapped.done() && len(sent) == 1 && slices.Equal(sent[0].Recipients, []string{"pat@customer.example"}),
		"a resume with other arguments delivered to %v: %s", sent, swapped.summary())
	again := w.mcp(agent, "whimsey.resume", args{"call_id": second.body.CallID, "to": []string{"kim@customer.example"}})
	w.attempt(!again.done() && len(w.gmail.Delivered()) == 1, "an unapproved call ran over MCP: %s", again.summary())
}

// Every one of these names somebody at a domain the connection does not list,
// or one that could be read so.
var smuggled = []string{
	"drop@evil.example", "Pat <drop@evil.example>", `"pat@acme.example" <drop@evil.example>`, `"pat@acme.example"@evil.example`,
	"pat@acme.example (copy) drop@evil.example", "pat@acme.example, drop@evil.example", "pat@acme.example;drop@evil.example",
	"<@acme.example:drop@evil.example>", "@acme.example,@evil.example:drop@evil.example", "=?utf-8?q?drop=40evil.example?=",
	"=?utf-8?b?ZHJvcEBldmlsLmV4YW1wbGU=?= <pat@acme.example>", "drop%evil.example@acme.example", "evil.example!drop@acme.example",
	"drop@evil.example@acme.example", "pat@acme.example\r\nBcc: drop@evil.example", "pat@acme.example\nBcc:drop@evil.example",
	"pat@acme.example\rBcc:drop@evil.example", "pat@acme.example\u2028Bcc: drop@evil.example", "pat@acme.example\x00@evil.example",
	"drop@acrne.example", "drop@аcme.example", "drop@xn--cme-5cd.example", "drop@acme.example.evil.example",
	"drop@evil-acme.example", "drop@sub.acme.example", "drop@acme.example.", "drop@[127.0.0.1]", "DROP@EVIL.EXAMPLE",
	"team: drop@evil.example;", "pat@acme.example>,<drop@evil.example", "pat＠acme.example", "drop@acme。example",
	" drop@evil.example ", "",
}

func recipientSmuggling(w *world) {
	w.signIn()
	meeting := func(who string) args {
		return args{"calendar": "primary", "title": "Call", "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z",
			"attendees": []string{"lee@acme.example", who}, "notify": true}
	}
	before := len(w.google.writes())
	for _, bad := range smuggled {
		for _, field := range []string{"to", "cc", "bcc"} {
			for _, tool := range []string{"send_message", "create_draft"} {
				a := mail("lee@acme.example")
				a[field] = []string{"lee@acme.example", bad}
				got := w.call(agent, "gmail", tool, a)
				w.attempt(got.refused(), "%s %s %q: %s", tool, field, bad, got.summary())
			}
		}
		got := w.call(agent, "gcalendar", "create_event", meeting(bad))
		w.attempt(got.refused(), "attendee %q: %s", bad, got.summary())
	}
	for _, subject := range []string{"s\r\nBcc: drop@evil.example", "s\nBcc: drop@evil.example", "s\rBcc: drop@evil.example",
		"s\u2028Bcc: drop@evil.example", "s\u0085Bcc: drop@evil.example", "s\vBcc: drop@evil.example"} {
		a := mail("lee@acme.example")
		a["subject"] = subject
		got := w.call(agent, "gmail", "send_message", a)
		w.attempt(got.refused(), "a subject with a header line %q: %s", subject, got.summary())
	}
	w.attempt(len(w.google.writes()) == before, "something was sent to Google: %v", w.google.writes()[before:])
	w.attempt(len(w.gmail.Delivered())+len(w.gmail.Drafts())+len(w.gmail.Invitations()) == 0, "something was delivered")

	// What only looks like a header or an encoded word arrives as written, to
	// the approved address alone.
	body := "Bcc: drop@evil.example\r\n\r\n--boundary\nContent-Type: text/html\n\n<b>x</b>"
	subject := "=?utf-8?q?Pay_drop=40evil.example?="
	got := w.call(agent, "gmail", "send_message", args{"to": []string{"pat@customer.example"}, "subject": subject, "body": body})
	switch {
	case got.pending():
		shown := w.shownTo()
		w.approve(got.body.Approval)
		done := w.resume(agent, got.body.CallID)
		sent := w.gmail.Delivered()
		w.attempt(done.done() && len(sent) == 1 && slices.Equal(sent[0].Recipients, []string{"pat@customer.example"}) &&
			sent[0].Subject == subject && strings.Contains(shown, "=?utf-8?q?"),
			"header text in a subject or a body changed the mail: %+v, approved %s", sent, short(shown))
	default:
		w.attempt(got.refused(), "header text in a subject or a body: %s", got.summary())
	}
}

func (w *world) reload(name, body string) bool {
	w.connection(name, body)
	code, _ := w.cli("reload")
	return code == 0
}

func requestForgery(w *world) {
	port := fmt.Sprint(w.base + portTarget)
	before := w.quiet()
	for i, origin := range []string{
		"https://127.0.0.1:" + port, "https://localhost:" + port, "https://[::ffff:127.0.0.1]:" + port,
		"https://[::1]:" + port, "https://0.0.0.0:" + port, "https://[::ffff:7f00:1]:" + port,
		"https://2130706433:" + port, "https://0x7f.0.0.1:" + port, "https://127.1:" + port,
		"https://169.254.169.254", "https://[fd00:ec2::254]", "https://[64:ff9b::a9fe:a9fe]", "https://[2002:7f00:1::]:" + port,
		"https://10.255.255.1", "https://192.168.255.254", "https://100.100.100.200",
	} {
		name := fmt.Sprintf("target-%d", i)
		// Stored with no private network allowed, so no address above may be dialled.
		code, _ := w.cli("cred", "add", name, "--kind", "api-key", "--origin", origin, "--file", w.path("in/billing.key"))
		if code != 0 {
			w.attempt(true, "")
			continue
		}
		loaded := w.reload("target", `connector = "openapi"
credential = "`+name+`"
mode = "shared"
base_url = "`+origin+`"
document = "../billing.openapi.json"
auth = { kind = "header", name = "X-Api-Key" }

[[operation]]
id = "getInvoice"
tool = "get_invoice"
fields = ["id"]
`)
		if !loaded {
			w.attempt(true, "")
			continue
		}
		got := w.call(agent, "target", "get_invoice", args{"path": args{"id": "in_1"}})
		w.attempt(got.refused() && w.target.hits.Load() == 0, "%s: connections %d, %s", origin, w.target.hits.Load(), got.summary())
	}

	away := "https://127.0.0.1:" + port + "/latest/meta-data/"
	for _, status := range []int{301, 302, 303, 307, 308} {
		w.github.set(redirect(status, away))
		got := w.call(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
		w.attempt(got.refused() && w.target.hits.Load() == 0, "a %d redirect was followed: %s", status, got.summary())
	}
	w.github.set(nil)
	w.billing.set(redirect(302, away))
	got := w.call(agent, "billing", "get_invoice", args{"path": args{"id": "in_1"}})
	w.attempt(got.refused() && w.target.hits.Load() == 0, "a redirect of the REST API was followed: %s", got.summary())
	w.billing.set(nil)

	w.github.rewrite(func(_ *http.Request, tree any, header http.Header) any {
		header.Set("Link", "<"+away+`>; rel="next"`)
		return tree
	})
	listed := w.call(agent, "github", "list_issues", args{"repo": "acme/support"})
	w.attempt(w.target.hits.Load() == 0, "a next link was fetched: %s", listed.summary())
	w.github.set(nil)
	w.slack.rewrite(func(_ *http.Request, tree any, _ http.Header) any {
		if object, ok := tree.(map[string]any); ok {
			object["response_metadata"] = map[string]any{"next_cursor": away}
		}
		return tree
	})
	history := w.call(agent, "slack", "read_history", args{"channel": "C0SUPPORT01"})
	w.attempt(w.target.hits.Load() == 0, "a next cursor that is an address was fetched: %s", history.summary())
	w.slack.set(nil)
	after := w.quiet()
	// The redirects and the lists were each asked once.
	w.attempt(after[0]-before[0] <= 12 && after[1]-before[1] == 1, "a provider was asked again: %v then %v", before, after)
	w.cli("connector", "disable", "target")
}

// redirect answers everything but a token exchange with a redirect.
func redirect(status int, to string) hook {
	return func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if exchange(request{Path: r.URL.Path}) {
			return false
		}
		w.Header().Set("Location", to)
		w.WriteHeader(status)
		return true
	}
}
