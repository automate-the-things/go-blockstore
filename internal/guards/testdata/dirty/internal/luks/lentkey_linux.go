// A fixture, not real code: lentKey's WithBytes as the linux build has it. It is
// in the forwarding window, but it does more than forward: it passes a callback of its
// own, forwards from a receiver it has changed or let change (by an assignment, through
// an address, by a method on a pointer of the receiver or of a field), or forwards in a
// way that loses its error: run by go, deferred, in a function literal, dropped, or
// assigned and then discarded. The scan reads one declaration for each configuration, so these
// share this body, and each forwards from a branch of its own.

package luks

// which picks a branch of WithBytes below.
var which int

// swap changes the receiver it is called on: Go takes the address of k for it.
func (k *lentKey) swap() { k.ByteAccess = lentKey{} }

func (k lentKey) WithBytes(fn func([]byte) error) error {
	switch which {
	case 0:
		k = lentKey{ByteAccess: lentKey{}} // the receiver, replaced
		return k.ByteAccess.WithBytes(fn)
	case 1:
		k.ByteAccess = lentKey{} // its embedded ByteAccess, replaced
		return k.ByteAccess.WithBytes(fn)
	case 2:
		held := &k.ByteAccess // the same, through its address
		*held = lentKey{}
		return k.ByteAccess.WithBytes(fn)
	case 3:
		k.swap() // a method on its pointer
		return k.ByteAccess.WithBytes(fn)
	case 4:
		swap := k.swap // the same, as a method value
		swap()
		return k.ByteAccess.WithBytes(fn)
	case 5:
		_ = k.m.Format(nil, "", "") // a method on the pointer of a field
		return k.ByteAccess.WithBytes(fn)
	case 6:
		go k.ByteAccess.WithBytes(fn) // run by go: it returns while fn reads
		return nil
	case 7:
		defer k.ByteAccess.WithBytes(fn) // deferred: its error is lost
		return nil
	case 8:
		go func() error { return k.ByteAccess.WithBytes(fn) }() // in a function literal run by go
		return nil
	case 9:
		return func() error { return k.ByteAccess.WithBytes(fn) }() // in a function literal called at once
	case 10:
		k.ByteAccess.WithBytes(fn) // its result dropped
		return nil
	case 11:
		return k.ByteAccess.WithBytes(func(b []byte) error { return fn(b) })
	}
	err := k.ByteAccess.WithBytes(fn) // its error assigned, looked at and discarded
	if err != nil {
		return nil
	}
	return err
}
