// Command qt-agent manages a Linux service's local credential state.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	certificates "github.com/xquantumtrust/core/packages/certificate-manager"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
)

var releaseVersion = "devel"

func execute(args []string) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(releaseVersion)
		return nil
	}
	if len(args) > 0 && args[0] == "report-inventory" {
		return reportInventory(args[1:])
	}
	if len(args) > 0 && (args[0] == "issue-service" || args[0] == "renew-service" || args[0] == "apply-plan") {
		return serviceCommand(args[0], args[1:])
	}
	if len(args) > 0 && args[0] == "discover" {
		return discover(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "run" {
		return runAgent(args[1:])
	}
	if len(args) < 1 || args[0] != "prepare-service" {
		return fmt.Errorf("usage: qt-agent prepare-service -state DIR -id UUID -name DNS [ -profile ML-DSA-65 ]")
	}
	flags := flag.NewFlagSet("prepare-service", flag.ContinueOnError)
	state := flags.String("state", "", "private agent state directory")
	id := flags.String("id", "", "authorized service UUID")
	dns := flags.String("name", "", "configured service DNS name")
	profile := flags.String("profile", provider.MLDSA65, "signature profile")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *state == "" || flags.NArg() != 0 {
		return fmt.Errorf("invalid service arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	message, err := certificates.PrepareService(ctx, *state, *id, *dns, *profile, provider.Go{})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(message)
}
func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
