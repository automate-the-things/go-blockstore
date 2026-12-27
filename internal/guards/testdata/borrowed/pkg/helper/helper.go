// A fixture, not real code: a package that nothing connects with go-enclave but its
// callers, and that reads the enclaves they hand it.

package helper

type Contents interface {
	WithBytes(fn func([]byte) error) error
}

func Read(c Contents) error { return c.WithBytes(nil) }

// Labeled is no interface a ByteAccess can be assigned to, but a wrapper of one can.

type Labeled interface {
	Contents
	Label() string
}

func ReadLabeled(c Labeled) error { return c.WithBytes(nil) }

func ReadAny[C Contents](c C) error { return c.WithBytes(nil) }

type ContentsAs[T any] interface {
	WithBytes(fn func(T) error) error
}

func ReadAs[T any](c ContentsAs[T], fn func(T) error) error { return c.WithBytes(fn) }

// Call selects no method: its caller did.

func Call(borrow func(func([]byte) error) error) error { return borrow(nil) }

// A method of that name that no enclave has.

type Buffer interface {
	WithBytes(content []byte) Buffer
}

func Fill(b Buffer) Buffer { return b.WithBytes(nil) }

type BufferOf[T any] interface {
	WithBytes(content []T) error
}

func FillOf[T any](b BufferOf[T]) error { return b.WithBytes(nil) }
