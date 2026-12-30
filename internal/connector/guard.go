package connector

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/Vasant18/whimsey/internal/model"
)

// Guarded is a tool whose call names something that already exists.
type Guarded interface {
	Tool
	// Guard returns the read that says where the thing lives now. It is a GET
	// or HEAD built from the effect alone, and is marked ReadOnly.
	Guard(e model.Effect, c Connection) (model.Request, error)
	// Admit judges the answer to that read. Only nil lets the call go on.
	Admit(r model.Response, e model.Effect, c Connection) error
}

// CheckGuard holds what a guard built to a read: a GET or HEAD, marked
// read-only, with no body.
func CheckGuard(r model.Request) error {
	switch {
	case r.Method != "GET" && r.Method != "HEAD":
		return errors.New("a guard is a GET or HEAD")
	case !r.ReadOnly:
		return errors.New("a guard is marked read-only")
	case len(r.Body) > 0:
		return errors.New("a guard has no body")
	}
	return nil
}

// checkGuarded refuses a tool with a method called Guard or Admit that does not
// make a whole Guarded, which would be served with no guard at all, and a guard
// on a read, which writes nothing.
func checkGuarded(t Tool, i Info) error {
	named := false
	for _, name := range []string{"Guard", "Admit"} {
		if _, ok := reflect.TypeOf(t).MethodByName(name); ok {
			named = true
		}
	}
	if !named {
		return nil
	}
	if _, whole := t.(Guarded); !whole {
		return fmt.Errorf("tool %s: it has half a guard: Guard and Admit come together, as the interface says", i.Name)
	}
	if i.Risk == model.RiskRead {
		return fmt.Errorf("tool %s: a read has no guard", i.Name)
	}
	return nil
}
