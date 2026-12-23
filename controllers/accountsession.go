package controllers

import "github.com/beego/beego/v2/core/logs"

// AccountSessionCheck, when set by a service, is asked before POST /token signs a session of the
// apps' credential for a named account (user_id > 0), with the app build asking (models.AppClientTag).
// false: no session, and the answer is success 0 with MsgAccountRefused. The service knows its own
// accounts; this module doesn't. Unset, or a panic inside it: the session is given, as without it.
//
// Set it before the server starts; it runs on every such login, so it must be quick.
var AccountSessionCheck func(userID int64, client string) (allowed bool)

// MsgAccountRefused answers a login whose account the service refused, whatever the reason.
const MsgAccountRefused = "account_refused"

func accountMayGetSession(userID int64, client string) (allowed bool) {
	if AccountSessionCheck == nil || userID <= 0 {
		return true
	}
	defer func() {
		if r := recover(); r != nil {
			logs.Error("token login: the service's account check failed: %v", r)
			allowed = true
		}
	}()
	return AccountSessionCheck(userID, client)
}
