package webauthn_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(webauthn.Version != "")
	// Output: true
}
