package vault

type Secret []byte

type Entry struct{ Value Secret }

func Open() Secret { return nil }

func Get() *Entry { return &Entry{} }

// A named list of secrets gives them away as much as one does.
type List []Secret

func All() List { return nil }

// Tree names itself, so following it must end.
type Tree []Tree

func Grow() Tree { return nil }
