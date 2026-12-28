package vault

type Secret []byte

type Entry struct{ Value Secret }

func Open() Secret { return nil }

func Get() *Entry { return &Entry{} }
