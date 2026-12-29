// A fixture proving the no-runtime-skip scanner does NOT fire on a method named
// Skip of a type that is not a testing handle, whatever the value is called.

package clean

import (
	"encoding/xml"
	check "testing"
)

type tokenReader struct{}

func (*tokenReader) Skip(int) {}

func (*tokenReader) SkipNow() {}

// FixtureConventionalName gives another type the name a testing handle has.
func FixtureConventionalName(t *tokenReader) {
	t.Skip(1)
	t.SkipNow()
}

// FixtureShadowed reuses the name of a testing handle for another type.
func FixtureShadowed(t *check.T) {
	t.Log("not a skip")
	{
		t := &tokenReader{}
		t.Skip(1)
	}
}

type tokenSuite struct {
	handle *check.T
	t      *tokenReader
}

// FixtureOtherField calls Skip on the field that is not the testing handle.
func (s *tokenSuite) FixtureOtherField() {
	s.handle.Helper()
	s.t.Skip(1)
}

// Skip is a method of its own, although the type embeds a testing handle.
type ownSkip struct {
	*check.T
}

func (ownSkip) Skip(int) {}

// FixtureOwnSkip calls the method that hides the embedded one.
func FixtureOwnSkip(o ownSkip) {
	o.Skip(1)
}

// FixtureStandardLibrary calls the Skip that a type of the standard library declares.
func FixtureStandardLibrary(d *xml.Decoder) error {
	return d.Skip()
}
