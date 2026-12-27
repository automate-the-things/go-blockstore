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

// A constraint that []byte satisfies lets the method be an enclave's.

func ReadBytes[T ~[]byte](c ContentsAs[T], fn func(T) error) error { return c.WithBytes(fn) }

func ReadSlice[S ~[]E, E any](c ContentsAs[S], fn func(S) error) error { return c.WithBytes(fn) }

func ReadByteSlice[S ~[]E, E ~byte](c ContentsAs[S], fn func(S) error) error {
	return c.WithBytes(fn)
}

func ReadNumbers[S ~[]E, E ~uint8 | ~uint32](c ContentsAs[S], fn func(S) error) error {
	return c.WithBytes(fn)
}

type Same[T any] interface{ ~[]byte | ~[]T }

func ReadSame[S Same[E], E any](c ContentsAs[S], fn func(S) error) error { return c.WithBytes(fn) }

// Each of T's two places in the method asks for an error, so T can be one.

type FailsAs[T any] interface {
	WithBytes(fn func([]byte) T) T
}

func ReadFailing[T any](c FailsAs[T], fn func([]byte) T) T { return c.WithBytes(fn) }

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

// []byte does not satisfy these constraints, so no enclave has the method.

func ReadText[T ~string](c ContentsAs[T], fn func(T) error) error { return c.WithBytes(fn) }

func ReadKey[T comparable](c ContentsAs[T], fn func(T) error) error { return c.WithBytes(fn) }

type SliceOf[E any] interface {
	WithBytes(fn func([]E) error) error
}

func ReadWords[E ~uint32](c SliceOf[E], fn func([]E) error) error { return c.WithBytes(fn) }

func ReadWordSlice[S ~[]E, E ~uint32](c ContentsAs[S], fn func(S) error) error {
	return c.WithBytes(fn)
}

// T is one type in both of its places, and []byte is not an error.

type Echo[T any] interface {
	WithBytes(fn func(T) T) error
}

func ReadEcho[T any](c Echo[T], fn func(T) T) error { return c.WithBytes(fn) }
