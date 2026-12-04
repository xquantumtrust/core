// Command qt provides access to QuantumTrust Core from a shell.
package main

import (
	"fmt"
	"os"
	"runtime/debug"

	tlsscanner "github.com/xquantumtrust/core/apps/tls-scanner"
)

var releaseVersion string

func main() {
	if len(os.Args) == 2 && os.Args[1] == "evaluate-profile" {
		if err := evaluateProfile(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-chain" {
		if err := verifyChain(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(scan(os.Args[2:], os.Stdout, os.Stderr, func(o tlsscanner.Options) (observer, error) { return tlsscanner.New(o) }))
	}
	if len(os.Args) != 2 || os.Args[1] != "version" {
		fmt.Fprintln(os.Stderr, "usage: qt version | qt scan [options] DOMAIN | qt verify-chain [options] | qt evaluate-profile")
		os.Exit(2)
	}
	version := "devel"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		version = info.Main.Version
	}
	if releaseVersion != "" {
		version = releaseVersion
	}
	fmt.Println(version)
}
