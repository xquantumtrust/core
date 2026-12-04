package certificates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xquantumtrust/core/packages/protocol"
)

func TestMigrationPolicyInheritance(t *testing.T) {
	task := MigrationTask{ID: protocol.NewRequestID(), Correlation: protocol.NewRequestID(), ServiceID: protocol.NewRequestID(), Name: "pilot.test", Fingerprint: strings.Repeat("a", 64), Version: "1.1", Profile: "target", Group: "MLKEM768"}
	if !task.Valid() {
		t.Fatal("supported target rejected")
	}
	for _, change := range []func(*MigrationTask){func(t *MigrationTask) { t.Version = "1.0" }, func(t *MigrationTask) { t.Profile = "current" }, func(t *MigrationTask) { t.Group = "X25519" }, func(t *MigrationTask) { t.Fingerprint = "unknown" }} {
		bad := task
		change(&bad)
		if bad.Valid() {
			t.Fatal("unsupported pilot accepted")
		}
	}
	dir := t.TempDir()
	g := "cert-" + strings.Repeat("0", 64)
	if e := os.Mkdir(filepath.Join(dir, g), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(g, filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	conf := filepath.Join(dir, g, "qt-profile.conf")
	if e := os.WriteFile(conf, policyBytes(task.Group), 0600); e != nil {
		t.Fatal(e)
	}
	if group, e := generationProfile(dir, nil); e != nil || group != task.Group {
		t.Fatal(group, e)
	}
	if e := os.WriteFile(conf, []byte("unrecognized policy"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := generationProfile(dir, nil); e == nil {
		t.Fatal("unknown previous policy accepted")
	}
}
