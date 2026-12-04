package certificates

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/xquantumtrust/core/packages/protocol"
)

type MigrationTask struct {
	ID          string `json:"id"`
	Correlation string `json:"correlation"`
	ServiceID   string `json:"serviceId"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Version     string `json:"version"`
	Profile     string `json:"profile"`
	Group       string `json:"group"`
}

var publicFingerprint = regexp.MustCompile("^[0-9a-f]{64}$")

func (t MigrationTask) Valid() bool {
	return protocol.ValidID(t.ID) && protocol.ValidID(t.Correlation) && protocol.ValidID(t.ServiceID) && publicFingerprint.MatchString(t.Fingerprint) &&
		t.Name != "" && (t.Version == "1.0" || t.Version == "1.1") && (t.Profile == "transition" || t.Profile == "target") &&
		(t.Group == "X25519MLKEM768" || t.Profile == "target" && t.Version == "1.1" && t.Group == "MLKEM768")
}
func policyBytes(group string) []byte {
	return []byte("ssl_ecdh_curve " + group + ";\nssl_conf_command SignatureAlgorithms mldsa65;\n")
}

type profileTarget interface {
	VerifyProfile(context.Context, string, string, *x509.CertPool, string) error
}
type stagedTarget struct {
	Target
	verifier      profileTarget
	group, serial string
}

func (t stagedTarget) Verify(ctx context.Context, name, serial string, trust *x509.CertPool) error {
	if serial != t.serial {
		return t.Target.Verify(ctx, name, serial, trust)
	}
	return t.verifier.VerifyProfile(ctx, name, serial, trust, t.group)
}
func generationProfile(dir string, task *MigrationTask) (string, error) {
	if task != nil {
		if !task.Valid() {
			return "", errors.New("invalid authorized pilot profile")
		}
		return task.Group, nil
	}
	active, err := currentGeneration(dir)
	if err != nil || active == "" {
		return "", err
	}
	path := filepath.Join(dir, active, "qt-profile.conf")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 160 || info.Mode().Perm() != 0600 {
		return "", errors.New("unsafe managed TLS profile")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, group := range []string{"X25519MLKEM768", "MLKEM768"} {
		if string(data) == string(policyBytes(group)) {
			return group, nil
		}
	}
	return "", errors.New("unrecognized previous managed TLS policy")
}
