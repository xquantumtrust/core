// Package discovery classifies only algorithm identifiers observed on the wire.
package discovery

import (
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/xquantumtrust/core/packages/protocol"
)

//go:embed readiness-v1.json
var registryJSON []byte

type Weights struct{ Chain, Key, Exchange int }

type registry struct {
	RuleVersion              string
	Weights                  Weights
	Signature, Key, Exchange map[string]string
}

var rules = func() registry {
	var r registry
	if err := json.Unmarshal(registryJSON, &r); err != nil {
		panic(err)
	}
	if r.RuleVersion != protocol.RuleVersion {
		panic("readiness registry version mismatch")
	}
	return r
}()

func ReadinessWeights() Weights { return rules.Weights }

func classify(names map[string]string, name string) string {
	if value, ok := names[strings.ToUpper(name)]; ok {
		return value
	}
	return "unknown"
}

func Signature(name string) string { return classify(rules.Signature, name) }
func Key(name string) string       { return classify(rules.Key, name) }
func Exchange(name string) string  { return classify(rules.Exchange, name) }
