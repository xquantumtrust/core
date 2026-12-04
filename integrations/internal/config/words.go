// Package config tokenizes local configuration without expanding or executing directives.
package config

import (
	"errors"
	"strings"
	"unicode"
)

func Tokens(input string, braces bool) ([]string, error) {
	var tokens []string
	var word strings.Builder
	var quote rune
	escaped, comment := false, false
	flush := func() {
		if word.Len() > 0 {
			tokens = append(tokens, word.String())
			word.Reset()
		}
	}
	for _, r := range input {
		if comment {
			if r == '\n' {
				comment = false
			}
			continue
		}
		if escaped {
			word.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if quote == r {
				quote = 0
			} else {
				word.WriteRune(r)
			}
			continue
		}
		switch {
		case r == '"' || r == '\'':
			quote = r
		case r == '#':
			flush()
			comment = true
		case unicode.IsSpace(r):
			flush()
		case braces && strings.ContainsRune("{};", r):
			flush()
			tokens = append(tokens, string(r))
		default:
			word.WriteRune(r)
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("unterminated configuration token")
	}
	flush()
	return tokens, nil
}

type Host struct{ Names, Certificates []string }

func Select(hosts []Host, global []string, wanted string) ([]string, error) {
	if len(hosts) == 0 {
		return global, nil
	}
	var output []string
	for _, h := range hosts {
		match := false
		for _, n := range h.Names {
			if strings.EqualFold(n, wanted) {
				match = true
			}
		}
		if (wanted == "" && len(hosts) == 1) || match {
			paths := h.Certificates
			if len(paths) == 0 {
				paths = global
			}
			output = append(output, paths...)
		}
	}
	if wanted == "" && len(hosts) > 1 {
		return nil, errors.New("virtual host selector required")
	}
	return output, nil
}
