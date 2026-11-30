package controllers

import (
	"fmt"
	"sync"
	"time"

	"github.com/BenMz/base_api/app"
	"github.com/beego/beego/v2/core/logs"
	"github.com/beego/beego/v2/server/web/context"
)

// Sessions phase A, DRY RUN (TL 2026-11-30): an integrator's token (kind=external_user) on a route
// served by ApiController is only logged, never refused; enforcement waits for hsingli's word.
// Integrators may call these routes today.
//
// One line per credential and route per integratorLogWindow, with the count since the last line, so a
// polling integrator can't flood the log:
//
//	integrator token on an app route (dry run): eu=<credential id> route=<METHOD pattern> count=<n>
var integratorLogWindow = 10 * time.Minute

type integratorRouteSeen struct {
	mu      sync.Mutex
	last    time.Time
	pending int64
}

var integratorRoutes sync.Map // "eu|route" -> *integratorRouteSeen

var integratorNow = time.Now

func noteIntegratorOnParentRoute(ctx *context.Context) {
	kind, _ := ctx.Input.GetData(app.CtxTokenKind).(string)
	if kind != app.KindExternalUser {
		return
	}
	eu, _ := ctx.Input.GetData(app.CtxTokenCredential).(int64)
	pattern, _ := ctx.Input.GetData("RouterPattern").(string)
	if pattern == "" {
		pattern = "?"
	}
	route := ctx.Input.Method() + " " + pattern
	v, _ := integratorRoutes.LoadOrStore(fmt.Sprintf("%d|%s", eu, route), &integratorRouteSeen{})
	seen := v.(*integratorRouteSeen)
	seen.mu.Lock()
	defer seen.mu.Unlock()
	seen.pending++
	now := integratorNow()
	if !seen.last.IsZero() && now.Sub(seen.last) < integratorLogWindow {
		return
	}
	logs.Warn("integrator token on an app route (dry run): eu=%d route=%s count=%d", eu, route, seen.pending)
	seen.last = now
	seen.pending = 0
}

// ResetIntegratorRouteLogForTest forgets what the dry-run log has seen and sets its clock (tests only).
func ResetIntegratorRouteLogForTest(now func() time.Time) (restore func()) {
	integratorRoutes = sync.Map{}
	old := integratorNow
	integratorNow = now
	return func() { integratorNow = old; integratorRoutes = sync.Map{} }
}
