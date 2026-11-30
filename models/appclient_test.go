package models

import (
	"net/http"
	"strings"
	"testing"
)

func TestAppClientTag(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	for _, c := range []struct {
		name string
		h    http.Header
		want string
	}{
		{"no header: an app from before them", h(), "pre-header"},
		{"all four", h("X-App-Platform", "android", "X-App-Flavor", "general", "X-App-Version", "1.6.98", "X-App-Build", "4123"), "android/general/1.6.98+4123"},
		{"names are case-insensitive", h("x-app-platform", "ios", "x-app-flavor", "VVZ15", "x-app-version", "3.2.1", "x-app-build", "877"), "ios/VVZ15/3.2.1+877"},
		{"one alone still counts", h("X-App-Version", "1.6.98"), "-/-/1.6.98+-"},
		{"a space or line break can't make a new field or line", h("X-App-Platform", "ios src=forged\nx", "X-App-Flavor", "a b", "X-App-Version", "1=2", "X-App-Build", "7/8+9"), "iossrcforgedx/ab/12+789"},
		{"nothing usable is -", h("X-App-Platform", "   ", "X-App-Flavor", "✓✓", "X-App-Version", "1.0", "X-App-Build", "1"), "-/-/1.0+1"},
		{"each value is capped", h("X-App-Platform", strings.Repeat("a", 40), "X-App-Flavor", "f", "X-App-Version", "v", "X-App-Build", "b"), strings.Repeat("a", 32) + "/f/v+b"},
	} {
		if got := AppClientTag(c.h); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if got := AppClientTag(c.h); strings.ContainsAny(got, " \t\r\n=") {
			t.Errorf("%s: %q is not one awk field", c.name, got)
		}
	}
}
