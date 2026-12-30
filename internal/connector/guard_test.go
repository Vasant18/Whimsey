package connector

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

type guarded struct {
	tool
	guard func(model.Effect, Connection) (model.Request, error)
}

func (g guarded) Guard(e model.Effect, c Connection) (model.Request, error) { return g.guard(e, c) }
func (guarded) Admit(model.Response, model.Effect, Connection) error        { return nil }

// A tool that has a Guard and no Admit, or an Admit and no Guard, would be
// served unguarded if only the full pair counted.
type guardOnly struct{ tool }

func (guardOnly) Guard(model.Effect, Connection) (model.Request, error) {
	return model.Request{Method: "GET", ReadOnly: true}, nil
}

type admitOnly struct{ tool }

func (admitOnly) Admit(model.Response, model.Effect, Connection) error { return nil }

// A Guard and an Admit of the wrong shape are not a guard, and say so.
type askew struct{ tool }

func (askew) Guard(model.Effect) (model.Request, error) {
	return model.Request{Method: "GET", ReadOnly: true}, nil
}
func (askew) Admit(model.Response) error { return nil }

func readOnly(model.Effect, Connection) (model.Request, error) {
	return model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Lit("things"), model.Arg("x")}}, nil
}

// A guard is a read built from the effect alone, and a tool that declares one
// is checked when it is registered.
func TestAGuardIsAReadOfTheEffect(t *testing.T) {
	good := guarded{tool{info(t, "comment", model.RiskWrite)}, readOnly}
	tools, err := registry(t, good).Tools(conn())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tools["comment"].(Guarded); !ok {
		t.Fatal("a guarded tool is no longer guarded after registration")
	}
	irreversible := guarded{tool{info(t, "purge", model.RiskIrreversible)}, readOnly}
	if _, err := registry(t, irreversible).Tools(conn()); err != nil {
		t.Errorf("an irreversible tool may be guarded: %v", err)
	}

	for name, bad := range map[string]Tool{
		"a read tool":      guarded{tool{info(t, "peek", model.RiskRead)}, readOnly},
		"a guard only":     guardOnly{tool{info(t, "comment", model.RiskWrite)}},
		"an admit only":    admitOnly{tool{info(t, "comment", model.RiskWrite)}},
		"guard only, read": guardOnly{tool{info(t, "peek", model.RiskRead)}},
		"the wrong shape":  askew{tool{info(t, "comment", model.RiskWrite)}},
	} {
		if _, err := registry(t, bad).Tools(conn()); err == nil {
			t.Errorf("%s was registered", name)
		}
	}

	// What a guard builds is held to a read, wherever it is sent.
	for name, r := range map[string]model.Request{
		"a get":              {Method: "GET", ReadOnly: true},
		"a head":             {Method: "HEAD", ReadOnly: true},
		"a get with a query": {Method: "GET", ReadOnly: true, Query: map[string][]string{"fields": {"project"}}},
	} {
		if err := CheckGuard(r); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, r := range map[string]model.Request{
		"a post":                 {Method: "POST", ReadOnly: true},
		"a delete":               {Method: "DELETE", ReadOnly: true},
		"a get not marked":       {Method: "GET"},
		"a get with a body":      {Method: "GET", ReadOnly: true, Body: []byte("{}")},
		"a lower case get":       {Method: "get", ReadOnly: true},
		"a head with a body":     {Method: "HEAD", ReadOnly: true, Body: []byte("x")},
		"a get, put in a header": {Method: "GET\r\nX: y", ReadOnly: true},
	} {
		if err := CheckGuard(r); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
