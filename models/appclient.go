package models

import (
	"net/http"
	"strings"
)

// The headers every SchoolAid app sends on its requests (from the release after 2026-11-30), so the
// versions in use are known before any version gate.
const (
	AppPlatformHeader = "X-App-Platform" // ios | android
	AppFlavorHeader   = "X-App-Flavor"   // SchoolAid, VVZ15, MSApp (iOS); general, valleverde, msApp (Android)
	AppVersionHeader  = "X-App-Version"  // the marketing version, e.g. 1.6.98
	AppBuildHeader    = "X-App-Build"    // the build number
)

// PreHeaderClient is the client= value of a call that carries none of the four headers: an app from
// before them, or a caller that isn't an app.
const PreHeaderClient = "pre-header"

const appClientValueMax = 32

// AppClientTag is the client= field of the token login line: platform/flavor/version+build, e.g.
// android/general/1.6.98+4123, or PreHeaderClient when none of the four headers is present. Header
// names are case-insensitive.
//
// The values are client-controlled, so each one keeps only [A-Za-z0-9._-], up to 32 characters, and
// "-" stands for one that is absent or has nothing left. The field never holds a space, '=', '/'
// (other than the separators), '+' (other than the separator) or a line break: it stays one field
// for token-users.sh's awk and can't forge another field or line.
func AppClientTag(h http.Header) string {
	platform, flavor := h.Get(AppPlatformHeader), h.Get(AppFlavorHeader)
	version, build := h.Get(AppVersionHeader), h.Get(AppBuildHeader)
	if platform == "" && flavor == "" && version == "" && build == "" {
		return PreHeaderClient
	}
	return appClientValue(platform) + "/" + appClientValue(flavor) + "/" + appClientValue(version) + "+" + appClientValue(build)
}

func appClientValue(v string) string {
	var b strings.Builder
	for _, r := range v {
		if b.Len() >= appClientValueMax {
			break
		}
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}
