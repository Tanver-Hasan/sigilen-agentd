package main

import (
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

// semverLike is what a control plane accepts as a release version.
var semverLike = regexp.MustCompile(`^v?\d+\.\d+\.\d+`)

func TestUnsetVersionIsADevelopmentBuild(t *testing.T) {
	// The test binary sets no main.version, like a source or plain docker build.
	if !strings.HasPrefix(version, devVersion) || semverLike.MatchString(version) {
		t.Fatalf("unset version = %q, want a development version", version)
	}
}

func TestDevelopmentVersion(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	settings := func(kv ...string) *debug.BuildInfo {
		info := &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}
		for i := 0; i < len(kv); i += 2 {
			info.Settings = append(info.Settings, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return info
	}
	for _, tc := range []struct {
		name string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{"no build info", nil, false, "dev"},
		{"no commit recorded, module version ignored", settings(), true, "dev"},
		{"commit", settings("vcs.revision", rev, "vcs.modified", "false"), true, "dev+0123456789ab"},
		{"modified tree", settings("vcs.revision", rev, "vcs.modified", "true"), true, "dev+0123456789ab.dirty"},
		{"unexpected revision", settings("vcs.revision", "not a commit id"), true, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := developmentVersion(tc.info, tc.ok)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			// The heartbeat contract: at most 64 characters; and never a
			// value that reads as a release.
			if len(got) > 64 || semverLike.MatchString(got) {
				t.Fatalf("%q breaks the heartbeat's version contract", got)
			}
		})
	}
}
