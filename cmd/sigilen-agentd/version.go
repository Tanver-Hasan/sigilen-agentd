package main

import (
	"runtime/debug"
	"strings"
)

// devVersion is the version of a build that did not set main.version: a
// source build or a plain docker build. It is deliberately not a semantic
// version, so nothing that compares versions (the control plane's
// version_status, for one) mistakes it for an old release.
const devVersion = "dev"

func init() {
	if version == "" {
		version = devVersion
	}
	if version == devVersion {
		version = developmentVersion(debug.ReadBuildInfo())
	}
}

// developmentVersion is "dev", or "dev+<commit>[.dirty]" when the toolchain
// recorded the commit. It fits the heartbeat's 64-character limit.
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
