package cloudflare

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	mostRecords = 100
	mostContent = 1 << 10
)

var errAnswer = errors.New("cloudflare: the answer is not one of this call")

// Filter reads an answer where the call is not known: records are held to the
// listed zones.
func (t tool) Filter(r model.Response) (connector.Result, error) { return t.filter(r, t.zones) }

// FilterFor holds the records to the zone that was asked for, and counts what
// was purged.
func (t tool) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	zone, _ := e.Fields["zone"].(string)
	if t.zones[zone] == "" {
		return connector.Result{}, errAnswer
	}
	out, err := t.filter(r, zones{zone: t.zones[zone]})
	if err != nil {
		return out, err
	}
	if paths, ok := e.Fields["paths"].([]any); ok && t.kind.name == purgeURLs {
		out.Data.(map[string]any)["count"] = int64(len(paths))
	}
	return out, nil
}

// envelope returns the result of an answer that says it succeeded. Cloudflare's
// messages are not passed on.
func (t tool) envelope(r model.Response) (map[string]any, error) {
	unreadable := func() (map[string]any, error) {
		if t.kind.risk == model.RiskRead {
			return nil, errAnswer
		}
		return nil, &model.Error{Code: model.CodeOutcomeUnknown, Message: "Cloudflare's answer does not say whether the cache was purged"}
	}
	decoded, err := strictjson.DecodeAnswer(r.Body, len(r.Body))
	if err != nil {
		return unreadable()
	}
	answer, _ := decoded.(map[string]any)
	success, said := answer["success"].(bool)
	switch {
	case !said:
		return unreadable()
	case !success:
		return nil, &model.Error{Code: model.CodeUpstreamError, Message: "Cloudflare says the call failed"}
	case r.Status != 200:
		return unreadable()
	}
	return answer, nil
}

func (t tool) filter(r model.Response, listed zones) (connector.Result, error) {
	answer, err := t.envelope(r)
	if err != nil {
		return connector.Result{}, err
	}
	if t.kind.name == listRecords {
		return records(answer, listed)
	}
	data, out := map[string]any{}, connector.Result{}
	result, _ := answer["result"].(map[string]any)
	// An ID of another shape would be words of the provider's.
	if id, ok := result["id"].(string); ok && zoneID.MatchString(id) {
		data["id"] = id
	} else {
		out.Notes = []string{"the answer holds no ID of the request"}
	}
	out.Data = data
	return out, nil
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// within reports a record's name that is a listed zone's or under one.
func within(name string, listed zones) bool {
	if len(name) > mostName {
		return false
	}
	name = lower(name)
	for zone := range listed {
		if name == zone || strings.HasSuffix(name, "."+zone) && len(name) > len(zone)+1 {
			return true
		}
	}
	return false
}

// otherZone reports a record that says it is of a zone that was not asked for.
func otherZone(record map[string]any, listed zones) bool {
	if v, there := record["zone_name"]; there {
		if name, ok := v.(string); !ok || listed[lower(name)] == "" {
			return true
		}
	}
	if v, there := record["zone_id"]; there {
		id, ok := v.(string)
		if !ok {
			return true
		}
		for _, listedID := range listed {
			if id == listedID {
				return false
			}
		}
		return true
	}
	return false
}

// more reports records that the page does not hold. A count that cannot be read
// is taken to say there are some.
func more(answer map[string]any, shown int) bool {
	v, there := answer["result_info"]
	if !there || v == nil {
		return shown >= mostRecords
	}
	info, ok := v.(map[string]any)
	if !ok {
		return true
	}
	said := false
	for key, most := range map[string]int64{"total_pages": 1, "total_count": int64(shown)} {
		v, there := info[key]
		if !there {
			continue
		}
		n, ok := v.(int64)
		if !ok || n > most {
			return true
		}
		said = true
	}
	return !said && shown >= mostRecords
}

func records(answer map[string]any, listed zones) (connector.Result, error) {
	list, ok := answer["result"].([]any)
	if !ok || len(list) > mostRecords {
		return connector.Result{}, errAnswer
	}
	shown := []any{}
	cut, wrong, outside := int64(0), 0, 0
	for _, x := range list {
		in, ok := x.(map[string]any)
		if !ok {
			wrong++
			continue
		}
		if otherZone(in, listed) {
			return connector.Result{}, errAnswer
		}
		name, ok := in["name"].(string)
		if !ok || !within(name, listed) {
			outside++
			continue
		}
		one := map[string]any{"name": name}
		for _, key := range []string{"type", "content"} {
			v, there := in[key]
			if !there {
				continue
			}
			s, ok := v.(string)
			if !ok {
				wrong++
				continue
			}
			if key == "content" && len(s) > mostContent {
				end := mostContent
				for end > 0 && !utf8.RuneStart(s[end]) {
					end--
				}
				s, cut = s[:end], cut+1
			}
			one[key] = s
		}
		if v, there := in["ttl"]; there {
			if n, ok := v.(int64); ok {
				one["ttl"] = n
			} else {
				wrong++
			}
		}
		if v, there := in["proxied"]; there {
			if b, ok := v.(bool); ok {
				one["proxied"] = b
			} else {
				wrong++
			}
		}
		shown = append(shown, one)
	}
	out := connector.Result{Data: map[string]any{"records": shown, "more": more(answer, len(list)), "cut": cut}}
	if outside > 0 {
		out.Notes = append(out.Notes, strconv.Itoa(outside)+" records that do not name the zone were left out")
	}
	if wrong > 0 {
		out.Notes = append(out.Notes, strconv.Itoa(wrong)+" values of the wrong kind were left out")
	}
	return out, nil
}
