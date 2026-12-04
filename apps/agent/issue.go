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
	"os/signal"
	"syscall"
	"time"
)

func serviceCommand(command string, args []string) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	renewing := command == "renew-service" || command == "apply-plan"
	once := false
	interval := time.Minute
	if renewing {
		f.BoolVar(&once, "once", false, "advance one durable renewal step")
		f.DurationVar(&interval, "interval", time.Minute, "maximum polling interval")
	}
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
	if renewing && (!managed || interval <= 0) {
		return fmt.Errorf("renewal requires a local reload target and positive interval")
	}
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
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	agent, err := sdk.OpenAgent(ctx, sdk.AgentConfig{Server: *server, StateDir: *state, ServerRoots: sr, IdentityRoots: ir}, nil)
	if err != nil {
		return err
	}
	defer agent.Close()
	if renewing {
		renewal := certificates.Renewal{Root: *state, ServiceID: *id, Name: *name, Roots: cr, Target: target, Orders: agent, Reporter: agent}
		for {
			step, end := context.WithTimeout(parent, 20*time.Second)
			var status certificates.RenewalStatus
			if command == "apply-plan" {
				renewal.Migration, err = agent.NextMigration(step, *id)
				if err != nil {
					end()
					return err
				}
			}
			if command == "apply-plan" && renewal.Migration == nil {
				status = certificates.RenewalStatus{ServiceID: *id, State: "idle"}
			} else {
				status, err = renewal.Step(step)
				if err == nil && status.State == "baseline_changed" && renewal.Migration != nil {
					err = agent.RejectMigrationBaseline(step, *renewal.Migration)
				}
			}
			end()
			if outErr := json.NewEncoder(os.Stdout).Encode(status); outErr != nil {
				return outErr
			}
			if err != nil {
				return err
			}
			if once {
				if status.Validity == "expired" {
					return fmt.Errorf("service certificate has expired")
				}
				return nil
			}
			delay := interval
			if until := time.Until(status.NextAttempt); until > 0 && until < delay {
				delay = until
			}
			select {
			case <-parent.Done():
				return nil
			case <-time.After(delay):
			}
		}
	}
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
