package shield

import (
	"regexp"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Action is what to do with a call. The zero value refuses.
type Action int

const (
	Refuse Action = iota
	Run
	Hold
)

// Decision is what AgentShield's answer comes to.
type Decision struct {
	Action Action
	Step   string
	Rule   string
	// Approval is the request a held call waits on, or the one just spent.
	Approval  string
	ExpiresMs int64
}

// Steps of AgentShield's decision order that Whimsey tells apart.
const (
	stepApproved   = "approved"
	stepDenied     = "approval-denied"
	stepUnshowable = "approval-unshowable"
)

const maxRule = 128

var stepForm = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)

type answer struct {
	Decision   string   `json:"decision"`
	Step       string   `json:"step"`
	Rule       string   `json:"rule"`
	Permission string   `json:"permission"`
	Reason     string   `json:"reason"`
	Failed     []string `json:"failed_rules"`
	Agent      string   `json:"agent"`
	Approval   string   `json:"approval"`
	ExpiresMs  int64    `json:"expires_ms"`
}

func parseAnswer(body []byte) (answer, error) {
	var a answer
	err := strictjson.Unmarshal(body, maxAnswer, &a)
	return a, err
}

// ruleName makes the control plane's text one short visible line.
func ruleName(s string) string {
	s = safeout.Line(s)
	for len(s) > maxRule {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// judge is the table of policy.md.
func judge(body []byte, agent string, floor model.Floor) (Decision, error) {
	a, err := parseAnswer(body)
	if err != nil || !stepForm.MatchString(a.Step) {
		return Decision{}, unusable("AgentShield's answer cannot be read")
	}
	d := Decision{Step: a.Step, Rule: ruleName(a.Rule)}
	refuse := func(code model.Code, message string) (Decision, error) {
		return d, &model.Error{Code: code, Message: message, Step: d.Step, Rule: d.Rule}
	}
	other := func(message string) (Decision, error) { return refuse(model.CodeControlPlaneRefused, message) }

	// A deny made before the agent is known names none.
	if a.Agent != agent && !(a.Decision == "deny" && a.Agent == "") {
		return other("AgentShield answered for another agent")
	}
	switch a.Decision {
	case "deny":
		switch a.Step {
		case stepUnshowable:
			return refuse(model.CodeApprovalUnshowable, "the call cannot be shown to an approver in full")
		case stepDenied:
			return refuse(model.CodeApprovalDenied, "a person denied the call")
		}
		return refuse(model.CodeDenied, "AgentShield denied the call")
	case "ask":
		if !approvalForm.MatchString(a.Approval) || a.ExpiresMs <= 0 {
			return other("AgentShield asked for approval and gave no usable request")
		}
		d.Action, d.Approval, d.ExpiresMs = Hold, a.Approval, a.ExpiresMs
		return d, nil
	case "allow":
		if a.Step == stepApproved {
			if !approvalForm.MatchString(a.Approval) {
				return other("AgentShield reports an approval and names none")
			}
			d.Action, d.Approval = Run, a.Approval
			return d, nil
		}
		if floor != model.FloorNone {
			return refuse(model.CodeFloorNotMet, "a person must approve this call, and AgentShield allowed it without one")
		}
		d.Action = Run
		return d, nil
	}
	return other("AgentShield's decision is not one Whimsey knows")
}
