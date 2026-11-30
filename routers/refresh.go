package routers

import (
	"github.com/BenMz/base_api/controllers"
	beego "github.com/beego/beego/v2/server/web"
)

// RegisterTokenRefresh mounts POST /token/refresh. Not in init(): only the service that owns the
// app_refresh_token table (schoolaid-api) calls it; positions and menu only verify tokens. check, if
// not nil, is asked about every refreshed user (controllers.RefreshSubjectCheck): the service's own
// view of whether that account may still sign in.
func RegisterTokenRefresh(check func(userID, subaccountID int64) (ok bool, reason string)) {
	controllers.RefreshSubjectCheck = check
	beego.Router("/token/refresh", &controllers.TokenRefreshController{})
}
