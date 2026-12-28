package schema

// Value is arguments that passed validation. Only this package makes one, so a
// tool that takes a Value never sees anything unchecked.
type Value struct{ v any }

// Get returns a property; an absent one is not Present.
func (v Value) Get(name string) Value {
	m, _ := v.v.(map[string]any)
	return Value{m[name]}
}

func (v Value) Present() bool { return v.v != nil }

func (v Value) Text() (string, bool) {
	s, ok := v.v.(string)
	return s, ok
}

func (v Value) Int() (int64, bool) {
	i, ok := v.v.(int64)
	return i, ok
}

func (v Value) Bool() (bool, bool) {
	b, ok := v.v.(bool)
	return b, ok
}

// Items returns the items of a list, and nil for anything else.
func (v Value) Items() []Value {
	l, ok := v.v.([]any)
	if !ok {
		return nil
	}
	out := make([]Value, len(l))
	for i, x := range l {
		out[i] = Value{x}
	}
	return out
}
