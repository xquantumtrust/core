package main

import (
	"encoding/json"
	"errors"
	"github.com/xquantumtrust/core/packages/policy-engine"
	"io"
)

func evaluateProfile(r io.Reader, w io.Writer) error {
	const limit = 1 << 20
	data, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return e
	}
	if len(data) > limit {
		return errors.New("profile request exceeds 1 MiB")
	}
	var in policy.ProfileRequest
	if e = json.Unmarshal(data, &in); e != nil {
		return e
	}
	out, e := policy.EvaluateProfile(in)
	if e != nil {
		return e
	}
	return json.NewEncoder(w).Encode(out)
}
