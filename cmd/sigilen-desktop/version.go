package main

import (
	"runtime/debug"
	"strings"
)

// devVersion is the version of a build that did not set main.version. It is
// deliberately not a semantic version (the same rule as sigilen-agentd).
const devVersion = "dev"

// version is overridden with -ldflags "-X main.version=<semver>"; keep it a
// var.
var version = devVersion

func init() {
	if version == "" {
		version = devVersion
	}
	if version == devVersion {
		version = developmentVersion(debug.ReadBuildInfo())
	}
}

// developmentVersion is "dev", or "dev+<commit>[.dirty]" when the toolchain
// recorded the commit.
func developmentVersion(info *debug.BuildInfo, ok bool) string {
	if !ok || info == nil {
		return devVersion
	}
	var revision, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = ".dirty"
			}
		}
	}
	if len(revision) < 12 || strings.Trim(revision, "0123456789abcdef") != "" {
		return devVersion
	}
	return devVersion + "+" + revision[:12] + dirty
}
