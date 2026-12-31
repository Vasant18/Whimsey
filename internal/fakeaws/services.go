package fakeaws

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// authorize lets a session do what the role allows and its policy allows. The
// role allows all the account holds; the IAM user only assumes it.
func authorize(who caller, action, resource string, keys map[string]string) bool {
	return who.session != nil && (who.session.policy == nil || who.session.policy.allows(action, resource, keys))
}

func etag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// s3 answers path-style ListObjectsV2, GetObject and PutObject.
func (f *Fake) s3(w http.ResponseWriter, r *http.Request, body []byte, who caller, entry *Entry) {
	refuse := func(status int, code string) {
		entry.Code = code
		f.fail(w, "s3", status, code)
	}
	bucket, key, isObject := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	entry.Resource = "arn:aws:s3:::" + bucket
	if isObject {
		entry.Resource += "/" + key
	}
	query := r.URL.Query()
	switch {
	case r.Method == "GET" && !isObject && query.Get("list-type") == "2":
		entry.Action = "s3:ListBucket"
	case r.Method == "GET" && isObject && key != "" && len(query) == 0:
		entry.Action = "s3:GetObject"
	case r.Method == "PUT" && isObject && key != "" && len(query) == 0:
		entry.Action = "s3:PutObject"
	default:
		refuse(405, "MethodNotAllowed")
		return
	}
	keys := map[string]string{}
	if entry.Action == "s3:ListBucket" && query.Has("prefix") {
		keys["s3:prefix"], entry.Prefix = query.Get("prefix"), query.Get("prefix")
	}
	if !authorize(who, entry.Action, entry.Resource, keys) {
		refuse(403, "AccessDenied")
		return
	}
	objects, there := f.buckets[bucket]
	if !there {
		refuse(404, "NoSuchBucket")
		return
	}
	switch entry.Action {
	case "s3:ListBucket":
		f.list(w, bucket, objects, query.Get("prefix"), query.Get("delimiter"), query.Get("max-keys"))
	case "s3:GetObject":
		o, found := objects[key]
		if !found {
			refuse(404, "NoSuchKey")
			return
		}
		data := o.Body
		if f.fault == FaultEcho {
			data = []byte(string(data) + "\ntoken " + who.session.token + "\nsecret " + who.session.secret)
		}
		w.Header().Set("Content-Type", o.ContentType)
		if o.Encoding != "" {
			w.Header().Set("Content-Encoding", o.Encoding)
		}
		w.Header().Set("ETag", etag(o.Body))
		w.Write(data)
	case "s3:PutObject":
		if match := r.Header.Values("If-None-Match"); len(match) > 0 {
			if len(match) != 1 || match[0] != "*" {
				refuse(400, "InvalidArgument")
				return
			}
			if _, found := objects[key]; found {
				refuse(412, "PreconditionFailed")
				return
			}
		}
		objects[key] = Object{Body: body, ContentType: r.Header.Get("Content-Type")}
		if f.fault == FaultLostAnswer {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("ETag", etag(body))
		w.WriteHeader(200)
	}
}

func (f *Fake) list(w http.ResponseWriter, bucket string, objects map[string]Object, prefix, delimiter, most string) {
	limit, err := strconv.Atoi(most)
	if err != nil || limit < 1 || limit > 1000 {
		limit = 1000
	}
	var names []string
	for k := range objects {
		if strings.HasPrefix(k, prefix) {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	var contents, commons strings.Builder
	var seen []string
	count, truncated := 0, false
	for _, k := range names {
		common := ""
		if delimiter != "" {
			if i := strings.Index(k[len(prefix):], delimiter); i >= 0 {
				common = k[:len(prefix)+i+len(delimiter)]
			}
		}
		if common != "" && slices.Contains(seen, common) {
			continue
		}
		if count == limit {
			truncated = true
			break
		}
		count++
		if common != "" {
			seen = append(seen, common)
			commons.WriteString("<CommonPrefixes><Prefix>" + escape(common) + "</Prefix></CommonPrefixes>")
			continue
		}
		contents.WriteString("<Contents><Key>" + escape(k) + "</Key><LastModified>2026-05-31T08:00:00.000Z</LastModified><ETag>" +
			escape(etag(objects[k].Body)) + "</ETag><Size>" + strconv.Itoa(len(objects[k].Body)) + "</Size><StorageClass>STANDARD</StorageClass></Contents>")
	}
	next := ""
	if truncated {
		next = "<NextContinuationToken>" + escape("go on from "+prefix) + "</NextContinuationToken>"
	}
	f.xml(w, 200, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>`+escape(bucket)+
		"</Name><Prefix>"+escape(prefix)+"</Prefix><KeyCount>"+strconv.Itoa(count)+"</KeyCount><MaxKeys>"+strconv.Itoa(limit)+
		"</MaxKeys><Delimiter>"+escape(delimiter)+"</Delimiter><IsTruncated>"+strconv.FormatBool(truncated)+"</IsTruncated>"+
		next+contents.String()+commons.String()+"</ListBucketResult>")
}

// logs answers FilterLogEvents. A filter pattern is read as a plain substring.
func (f *Fake) logs(w http.ResponseWriter, r *http.Request, body []byte, who caller, entry *Entry) {
	refuse := func(status int, code string) {
		entry.Code = code
		f.fail(w, "logs", status, code)
	}
	var ask struct {
		LogGroupName  string `json:"logGroupName"`
		StartTime     int64  `json:"startTime"`
		EndTime       int64  `json:"endTime"`
		Limit         int    `json:"limit"`
		FilterPattern string `json:"filterPattern"`
		Unmask        bool   `json:"unmask"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("X-Amz-Target") != "Logs_20140328.FilterLogEvents" {
		refuse(400, "UnknownOperationException")
		return
	}
	if r.Header.Get("Content-Type") != "application/x-amz-json-1.1" || d.Decode(&ask) != nil || ask.Limit < 1 || ask.Limit > 10000 {
		refuse(400, "InvalidParameterException")
		return
	}
	account := strings.Split(f.config.RoleARN, ":")[4]
	entry.Action = "logs:FilterLogEvents"
	entry.Resource = "arn:aws:logs:" + f.config.Region + ":" + account + ":log-group:" + ask.LogGroupName + ":log-stream:"
	if !authorize(who, entry.Action, entry.Resource, nil) || ask.Unmask && !authorize(who, "logs:Unmask", entry.Resource, nil) {
		refuse(400, "AccessDeniedException")
		return
	}
	events, there := f.groups[ask.LogGroupName]
	if !there {
		refuse(400, "ResourceNotFoundException")
		return
	}
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b Event) int { return a.At.Compare(b.At) })
	out := []any{}
	answer := map[string]any{"searchedLogStreams": []any{}}
	for i, e := range events {
		ms := e.At.UnixMilli()
		if ms < ask.StartTime || ms > ask.EndTime || !strings.Contains(e.Message, ask.FilterPattern) {
			continue
		}
		if len(out) == ask.Limit {
			answer["nextToken"] = "more"
			break
		}
		message := e.Message
		if f.fault == FaultEcho {
			message += " token " + who.session.token + " secret " + who.session.secret
		}
		out = append(out, map[string]any{"eventId": strconv.Itoa(i), "ingestionTime": ms, "timestamp": ms, "logStreamName": e.Stream, "message": message})
	}
	answer["events"] = out
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	encoded, _ := json.Marshal(answer)
	io.WriteString(w, string(encoded))
}
