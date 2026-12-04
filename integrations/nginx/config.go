// Package nginx reads certificate directives from explicitly supplied Nginx configuration.
package nginx

import (
	"errors"
	"github.com/xquantumtrust/core/integrations/internal/config"
)

func Certificates(input []byte, server string) ([]string, error) {
	tokens, err := config.Tokens(string(input), true)
	if err != nil {
		return nil, err
	}
	var hosts []config.Host
	var global, stmt []string
	var stack []int
	active := -1
	for _, word := range tokens {
		switch word {
		case "{":
			stack = append(stack, active)
			if len(stmt) == 1 && stmt[0] == "server" {
				hosts = append(hosts, config.Host{})
				active = len(hosts) - 1
			}
			stmt = nil
		case "}":
			if len(stack) == 0 {
				return nil, errors.New("unbalanced configuration")
			}
			active = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stmt = nil
		case ";":
			if len(stmt) > 1 {
				switch stmt[0] {
				case "server_name":
					if active >= 0 {
						hosts[active].Names = append(hosts[active].Names, stmt[1:]...)
					}
				case "ssl_certificate":
					if len(stmt) != 2 {
						return nil, errors.New("invalid certificate directive")
					}
					if active >= 0 {
						hosts[active].Certificates = append(hosts[active].Certificates, stmt[1])
					} else {
						global = append(global, stmt[1])
					}
				}
			}
			stmt = nil
		default:
			stmt = append(stmt, word)
		}
	}
	if len(stack) > 0 || len(stmt) > 0 {
		return nil, errors.New("incomplete configuration")
	}
	return config.Select(hosts, global, server)
}
