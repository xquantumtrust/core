package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/xquantumtrust/core/integrations"
	certificates "github.com/xquantumtrust/core/packages/certificate-manager"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/sdk"
	"os"
	"time"
)

func issueService(args []string) error {
	f := flag.NewFlagSet("issue-service", flag.ContinueOnError)
	server := f.String("server", "", "registered HTTPS origin")
	state := f.String("state", "", "private state directory")
	trust := f.String("server-ca", "", "server root bundle")
	identity := f.String("identity-ca", "", "agent issuer bundle")
	service := f.String("service-ca", "", "trusted service CA bundle")
	id := f.String("id", "", "assigned service UUID")
	name := f.String("name", "", "assigned service DNS name")
	target := integrations.ReloadTarget{}
	f.StringVar(&target.Profile, "reload", "", "configured nginx, apache or docker service")
	f.StringVar(&target.Address, "health-address", "", "local TLS endpoint (IP:port)")
	f.StringVar(&target.Config, "service-config", "", "absolute nginx or apache configuration path")
	f.StringVar(&target.Container, "container", "", "managed Docker container")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected argument")
	}
	managed := target != (integrations.ReloadTarget{})
	if managed {
		target.TrustFile = *service
		if err := target.Validate(); err != nil {
			return err
		}
	}
	sr, err := roots(*trust)
	if err != nil {
		return err
	}
	ir, err := roots(*identity)
	if err != nil {
		return err
	}
	cr, err := roots(*service)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	agent, err := sdk.OpenAgent(ctx, sdk.AgentConfig{Server: *server, StateDir: *state, ServerRoots: sr, IdentityRoots: ir}, nil)
	if err != nil {
		return err
	}
	defer agent.Close()
	m, err := certificates.PrepareService(ctx, *state, *id, *name, provider.MLDSA65, provider.Go{})
	if err != nil {
		return err
	}
	issued, err := agent.Order(ctx, m)
	if err != nil {
		return err
	}
	if managed {
		err = certificates.ActivateIssued(ctx, *state, issued, cr, time.Now(), target)
	} else {
		err = certificates.InstallIssued(ctx, *state, issued, cr, time.Now())
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"agentId": agent.ID(), "serviceId": *id, "requestId": m.RequestID, "serial": issued.Serial})
}
