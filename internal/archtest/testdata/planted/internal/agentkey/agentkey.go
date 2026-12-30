package agentkey

type Key struct{ seed []byte }

func Read() *Key { return &Key{} }
