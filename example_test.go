package webauthn_test

import (
	"fmt"
	"log"

	"github.com/google/uuid"

	"github.com/bowerbird-si/laravel-go-webauthn"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	cfg, err := webauthn.NewConfig(
		"example.com",
		"https://example.com",
		webauthn.WithRPName("Example"),
	)
	if err != nil {
		log.Fatal(err)
	}

	service, err := webauthn.NewService(cfg)
	if err != nil {
		log.Fatal(err)
	}

	start, err := service.BeginRegistration(uuid.New(), "alice", "Alice", nil)
	if err != nil {
		log.Fatal(err)
	}

	// Bind start.ChallengeID to the authenticated browser session and return
	// start.Options to navigator.credentials.create().
	fmt.Println(start.Options.Response.RelyingParty.ID, len(start.ChallengeID.Value()))
	// Output: example.com 43
}

func ExampleNewConfig_localhost() {
	cfg, err := webauthn.NewConfig(
		"localhost",
		"http://localhost:3000",
		webauthn.WithAllowInsecureLocalhost(),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cfg.RPID(), cfg.RPOrigin())
	// Output: localhost http://localhost:3000
}
