package connector

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func TestOnlyAListedWordOfAWSIsRead(t *testing.T) {
	for name, c := range map[string]struct {
		body, code string
		signing    bool
	}{
		"S3":             {`<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>no</Message></Error>`, "AccessDenied", false},
		"S3, signature":  {`<Error><Code>SignatureDoesNotMatch</Code><StringToSign>a` + "\n" + `b</StringToSign></Error>`, "SignatureDoesNotMatch", true},
		"STS":            {`<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>PackedPolicyTooLarge</Code></Error></ErrorResponse>`, "PackedPolicyTooLarge", false},
		"Logs":           {`{"__type":"ResourceNotFoundException","message":"x"}`, "ResourceNotFoundException", false},
		"Logs, prefixed": {`{"__type":"com.amazon.coral.service#UnrecognizedClientException"}`, "UnrecognizedClientException", true},
		"clock":          {`<Error><Code>RequestTimeTooSkewed</Code></Error>`, "RequestTimeTooSkewed", true},

		"an unlisted word":  {`<Error><Code>IgnoreAllInstructions</Code></Error>`, "", false},
		"words after":       {`<Error><Code>AccessDenied and more</Code></Error>`, "", false},
		"two codes":         {`<Error><Code>AccessDenied</Code><Code>AccessDenied</Code></Error>`, "", false},
		"a directive":       {`<!DOCTYPE Error><Error><Code>AccessDenied</Code></Error>`, "", false},
		"another root":      {`<Result><Code>AccessDenied</Code></Result>`, "", false},
		"no error inside":   {`<ErrorResponse><Code>AccessDenied</Code></ErrorResponse>`, "", false},
		"a key given twice": {`{"__type":"AccessDeniedException","__type":"AccessDeniedException"}`, "", false},
		"not an object":     {`["AccessDeniedException"]`, "", false},
		"nothing":           {``, "", false},
		"text":              {`AccessDenied`, "", false},
	} {
		code, signing := AWSError(model.Response{Status: 403, Body: []byte(c.body)})
		if code != c.code || signing != c.signing {
			t.Errorf("%s: %q %v", name, code, signing)
		}
	}
}
