// Package apache reads SSLCertificateFile bindings from configured virtual hosts.
package apache

import (
	"errors"
	"github.com/xquantumtrust/core/integrations/internal/config"
	"strings"
)

func Certificates(input []byte, server string) ([]string, error) {
	var hosts []config.Host
	var global []string
	active := -1
	for _, line := range strings.Split(string(input), "\n") {
		words, err := config.Tokens(line, false)
		if err != nil {
			return nil, err
		}
		if len(words) == 0 {
			continue
		}
		switch strings.ToLower(words[0]) {
		case "<virtualhost":
			if active >= 0 {
				return nil, errors.New("nested virtual host")
			}
			hosts = append(hosts, config.Host{})
			active = len(hosts) - 1
		case "</virtualhost>":
			if active < 0 {
				return nil, errors.New("unexpected virtual host end")
			}
			active = -1
		case "servername", "serveralias":
			if active >= 0 {
				for _, n := range words[1:] {
					name, _, _ := strings.Cut(n, ":")
					hosts[active].Names = append(hosts[active].Names, name)
				}
			}
		case "sslcertificatefile":
			if len(words) != 2 {
				return nil, errors.New("invalid certificate directive")
			}
			if active >= 0 {
				hosts[active].Certificates = append(hosts[active].Certificates, words[1])
			} else {
				global = append(global, words[1])
			}
		}
	}
	if active >= 0 {
		return nil, errors.New("unterminated virtual host")
	}
	return config.Select(hosts, global, server)
}
