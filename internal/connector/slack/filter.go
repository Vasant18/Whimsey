package slack

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxAnswer = 8 << 20

var errAnswer = errors.New("slack: the answer is not what this tool reads")

// Slack answers 200 with a code when it refuses. Only the code is read, and
// none of its text is passed on.
var refusals = map[model.Code]struct {
	message string
	codes   []string
}{
	model.CodeUpstreamNotFound: {"Slack has no such channel or message", []string{
		"channel_not_found", "thread_not_found", "message_not_found",
	}},
	model.CodeUpstreamForbidden: {"Slack refused: check that the app is in the channel, its scopes and its token", []string{
		"not_in_channel", "is_archived", "missing_scope", "no_permission", "not_authed", "invalid_auth",
		"account_inactive", "token_revoked", "token_expired", "not_allowed_token_type", "access_denied",
		"ekm_access_denied", "org_login_required", "team_access_not_granted", "two_factor_setup_required",
		"app_access_restricted", "posting_to_channel_denied", "messages_tab_disabled", "cannot_reply_to_message",
		"restricted_action", "restricted_action_non_threadable_channel", "restricted_action_read_only_channel",
		"restricted_action_thread_locked", "restricted_action_thread_only_channel",
	}},
	model.CodeUpstreamRateLimited: {"Slack is limiting requests", []string{
		"ratelimited", "rate_limited", "message_limit_exceeded",
	}},
}

// Slack says of these that part of the work may have been done.
var halfDone = []string{"fatal_error", "internal_error", "service_unavailable"}

func refusal(code model.Code, message string) error {
	return &model.Error{Code: code, Message: message}
}

// Filter reads an answer. Where a write's answer does not say what happened, it
// is not called a failure: the agent would post again.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	unsure := func() (connector.Result, error) {
		if t.kind.risk == model.RiskRead {
			return connector.Result{}, errAnswer
		}
		return connector.Result{}, refusal(model.CodeOutcomeUnknown,
			"Slack's answer does not say whether the message was posted: check the channel before sending it again")
	}
	if r.Status != 200 {
		return connector.Result{}, errAnswer
	}
	decoded, err := strictjson.DecodeAnswer(r.Body, maxAnswer)
	if err != nil {
		return unsure()
	}
	answer, _ := decoded.(map[string]any)
	ok, said := answer["ok"].(bool)
	if !said {
		return unsure()
	}
	if ok {
		return t.kind.filter(answer, t.on)
	}
	why, _ := answer["error"].(string)
	if slices.Contains(halfDone, why) && t.kind.risk != model.RiskRead {
		return unsure()
	}
	for code, r := range refusals {
		if slices.Contains(r.codes, why) {
			return connector.Result{}, refusal(code, r.message)
		}
	}
	return connector.Result{}, refusal(model.CodeUpstreamError, "Slack failed the call")
}

var entities = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&")

// put copies a string under a name, with Slack's entities read so that the
// secret search sees the characters. Another kind of value becomes one that
// the projection counts and leaves out.
func put(out map[string]any, as string, from map[string]any, name string) {
	switch v := from[name].(type) {
	case string:
		out[as] = entities.Replace(v)
	case nil:
	default:
		out[as] = map[string]any{}
	}
}

func channelsAnswer(answer map[string]any, on settings) (connector.Result, error) {
	channels, ok := answer["channels"].([]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out, listed := []any{}, []string{}
	for _, x := range channels {
		m, ok := x.(map[string]any)
		if !ok {
			// Counted and left out by the projection.
			out = append(out, false)
			continue
		}
		id, _ := m["id"].(string)
		// Anything but an absent or false mark is read as a direct message.
		direct := m["is_im"] != nil && m["is_im"] != false || m["is_mpim"] != nil && m["is_mpim"] != false
		if direct || !slices.Contains(on.channels, id) || slices.Contains(listed, id) {
			continue
		}
		listed = append(listed, id)
		item := map[string]any{"id": id}
		put(item, "name", m, "name")
		switch topic := m["topic"].(type) {
		case map[string]any:
			put(item, "topic", topic, "value")
		case nil:
		default:
			item["topic"] = map[string]any{}
		}
		out = append(out, item)
	}
	result := connector.Result{Data: out}
	if missing := len(on.channels) - len(listed); missing > 0 {
		result.Notes = append(result.Notes, strconv.Itoa(missing)+
			" allowed channels are not listed: the app is not in them, or they are archived or direct messages")
		meta, _ := answer["response_metadata"].(map[string]any)
		if next := meta["next_cursor"]; next != nil && next != "" {
			result.Notes = append(result.Notes, "Slack has more than one page of channels and only the first is read")
		}
	}
	return result, nil
}

// messages reads a page of messages in the order Slack gave them.
func messages(answer map[string]any, names ...string) ([]any, error) {
	list, ok := answer["messages"].([]any)
	if !ok {
		return nil, errAnswer
	}
	out := []any{}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			out = append(out, false)
			continue
		}
		item := map[string]any{}
		for _, name := range names {
			put(item, name, m, name)
		}
		// An app that posts as itself has no user.
		if m["user"] == nil {
			put(item, "user", m, "bot_id")
		}
		out = append(out, item)
	}
	return out, nil
}

// page adds the cursor of the next page, if there is one that can be sent back.
func page(answer map[string]any, list []any) connector.Result {
	data := map[string]any{"messages": list}
	result := connector.Result{Data: data}
	more := answer["has_more"] != nil && answer["has_more"] != false
	switch meta := answer["response_metadata"].(type) {
	case map[string]any:
		switch next := meta["next_cursor"].(type) {
		case string:
			if next != "" && valid("cursor", next) {
				data["next_cursor"] = next
			} else if next != "" {
				more = true
			}
		case nil:
		default:
			more = true
		}
	case nil:
	default:
		more = true
	}
	if more && data["next_cursor"] == nil {
		result.Notes = append(result.Notes, "there may be more messages, and Slack gave no page cursor that can be used")
	}
	return result
}

// historyAnswer turns Slack's newest-first page round, so that what was posted
// in parts is read, and searched, in order.
func historyAnswer(answer map[string]any, _ settings) (connector.Result, error) {
	list, err := messages(answer, "user", "text", "ts", "thread_ts")
	if err != nil {
		return connector.Result{}, err
	}
	slices.Reverse(list)
	return page(answer, list), nil
}

func threadAnswer(answer map[string]any, _ settings) (connector.Result, error) {
	list, err := messages(answer, "user", "text", "ts")
	if err != nil {
		return connector.Result{}, err
	}
	return page(answer, list), nil
}

// postedAnswer keeps the timestamp of what was posted. Nothing but a timestamp
// is let through, because the result of a write is not marked as someone else's
// text.
func postedAnswer(answer map[string]any, _ settings) (connector.Result, error) {
	ts, _ := answer["ts"].(string)
	if !timestamp.MatchString(ts) {
		return connector.Result{}, errAnswer
	}
	result := connector.Result{Data: map[string]any{"ts": ts}}
	if warning, _ := answer["warning"].(string); strings.Contains(warning, "message_truncated") {
		result.Notes = []string{"Slack cut the message: what was posted is shorter than what was approved"}
	}
	return result, nil
}
