package model

// Code is an error code of the HTTP API, MCP and the CLI.
type Code string

const (
	CodeBadRequest              Code = "bad_request"
	CodeUnauthenticated         Code = "unauthenticated"
	CodeDenied                  Code = "denied"
	CodeApprovalDenied          Code = "approval_denied"
	CodeApprovalUnshowable      Code = "approval_unshowable"
	CodeFloorNotMet             Code = "floor_not_met"
	CodeNotFound                Code = "not_found"
	CodeCallStale               Code = "call_stale"
	CodeAlreadyRun              Code = "already_run"
	CodeNeedsReconnect          Code = "needs_reconnect"
	CodeCallExpired             Code = "call_expired"
	CodeTooLarge                Code = "too_large"
	CodeBoundViolation          Code = "bound_violation"
	CodeSecretInRequest         Code = "secret_in_request"
	CodeRateLimited             Code = "rate_limited"
	CodeControlPlaneRefused     Code = "control_plane_refused"
	CodeUpstreamError           Code = "upstream_error"
	CodeUpstreamForbidden       Code = "upstream_forbidden"
	CodeUpstreamNotFound        Code = "upstream_not_found"
	CodeUpstreamRateLimited     Code = "upstream_rate_limited"
	CodeOutcomeUnknown          Code = "outcome_unknown"
	CodeSealed                  Code = "sealed"
	CodeControlPlaneUnavailable Code = "control_plane_unavailable"
	CodeChainUnavailable        Code = "chain_unavailable"
	CodeBusy                    Code = "busy"
	CodeInternal                Code = "internal"
)

var statuses = map[Code]int{
	CodeBadRequest: 400, CodeUnauthenticated: 401,
	CodeDenied: 403, CodeApprovalDenied: 403, CodeApprovalUnshowable: 403, CodeFloorNotMet: 403,
	CodeNotFound: 404, CodeCallStale: 409, CodeAlreadyRun: 409, CodeNeedsReconnect: 409,
	CodeCallExpired: 410, CodeTooLarge: 413, CodeBoundViolation: 422, CodeSecretInRequest: 422,
	CodeRateLimited: 429, CodeControlPlaneRefused: 502, CodeUpstreamError: 502,
	CodeUpstreamForbidden: 502, CodeUpstreamNotFound: 502, CodeUpstreamRateLimited: 502,
	CodeOutcomeUnknown: 502, CodeSealed: 503, CodeControlPlaneUnavailable: 503,
	CodeChainUnavailable: 503, CodeBusy: 503, CodeInternal: 500,
}

// Status is the HTTP status of the code; 500 for a code not in the table.
func (c Code) Status() int {
	if s, ok := statuses[c]; ok {
		return s
	}
	return 500
}

// Error is a refusal or a failure as a caller sees it. Message and Field are
// written by Whimsey: provider text and argument values never go in them.
type Error struct {
	Code        Code
	Message     string
	Field       string
	Step        string
	Rule        string
	CallID      string
	RetryAfterS int64
}

func (e *Error) Error() string { return e.Message + " (" + string(e.Code) + ")" }
