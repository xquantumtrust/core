// Package integrations expands explicitly configured service bindings into certificate sources.
package integrations

import (
	"errors"
	"github.com/xquantumtrust/core/integrations/apache"
	"github.com/xquantumtrust/core/integrations/docker"
	"github.com/xquantumtrust/core/integrations/nginx"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Adapter struct {
	Kind            string `json:"kind"`
	Reference       string `json:"reference"`
	Service         string `json:"service"`
	Config          string `json:"config"`
	Root            string `json:"root"`
	VirtualHost     string `json:"virtualHost,omitempty"`
	CertificatePath string `json:"certificatePath,omitempty"`
}

func readConfig(path string) ([]byte, error) {
	i, err := os.Stat(path)
	if err != nil || !i.Mode().IsRegular() || i.Size() > 1<<20 {
		return nil, errors.New("unreadable")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if len(b) > 1<<20 {
		return nil, errors.New("too large")
	}
	return b, err
}
func resolve(a Adapter) ([]string, string) {
	raw, err := readConfig(a.Config)
	if err != nil {
		return nil, "unreadable"
	}
	var paths []string
	switch a.Kind {
	case "nginx":
		paths, err = nginx.Certificates(raw, a.VirtualHost)
	case "apache":
		paths, err = apache.Certificates(raw, a.VirtualHost)
	case "docker":
		var p string
		p, err = docker.Certificate(raw, a.CertificatePath)
		paths = []string{p}
	default:
		return nil, "unsupported_adapter"
	}
	if err != nil {
		return nil, "invalid_binding"
	}
	if len(paths) == 0 {
		return nil, "no_certificate"
	}
	sort.Strings(paths)
	return paths, ""
}
func Sources(adapters []Adapter) ([]discovery.Source, []discovery.Problem, error) {
	var out []discovery.Source
	var problems []discovery.Problem
	if len(adapters) > 512 {
		return nil, nil, errors.New("too many configured adapters")
	}
	ids := map[string]bool{}
	for _, a := range adapters {
		if !discovery.ValidReference(a.Reference) || !discovery.ValidReference(a.Service) || len(a.Reference) > 115 || ids[a.Reference] || !filepath.IsAbs(a.Root) {
			return nil, nil, errors.New("invalid adapter configuration")
		}
		ids[a.Reference] = true
		paths, code := resolve(a)
		if code != "" {
			problems = append(problems, discovery.Problem{Source: a.Reference, Code: code})
			continue
		}
		for i, p := range paths {
			ref := a.Reference + "-" + strconv.Itoa(i+1)
			if p == "" || strings.ContainsAny(p, "$*?") || strings.Contains(p, "://") {
				problems = append(problems, discovery.Problem{Source: ref, Code: "unsupported_path"})
				continue
			}
			if a.Kind == "docker" {
				var err error
				p, err = filepath.Rel(a.Root, p)
				if err != nil {
					problems = append(problems, discovery.Problem{Source: ref, Code: "outside_root"})
					continue
				}
			} else {
				p = strings.TrimPrefix(p, "/")
			}
			if !filepath.IsLocal(p) {
				problems = append(problems, discovery.Problem{Source: ref, Code: "outside_root"})
				continue
			}
			out = append(out, discovery.Source{Reference: ref, Path: p, Root: a.Root, Service: a.Service, Usage: "server"})
		}
	}
	return out, problems, nil
}
