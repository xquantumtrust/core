// Package docker resolves one configured certificate through an exported read-only bind mount.
package docker

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

type mount struct {
	Type, Source, Destination string
	RW                        bool
}

func Certificate(input []byte, inside string) (string, error) {
	if !filepath.IsAbs(inside) || filepath.Clean(inside) != inside {
		return "", errors.New("absolute container certificate path required")
	}
	var mounts []mount
	if err := json.Unmarshal(input, &mounts); err != nil {
		return "", errors.New("invalid mounts snapshot")
	}
	best := -1
	var selected mount
	var rel string
	for _, m := range mounts {
		if !filepath.IsAbs(m.Destination) {
			continue
		}
		r, err := filepath.Rel(m.Destination, inside)
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			continue
		}
		if len(m.Destination) > best {
			best = len(m.Destination)
			selected = m
			rel = r
		}
	}
	if best < 0 || selected.RW || selected.Type != "bind" || !filepath.IsAbs(selected.Source) {
		return "", errors.New("no applicable read-only bind")
	}
	return filepath.Join(selected.Source, rel), nil
}
