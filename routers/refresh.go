package routers

import (
	"github.com/BenMz/base_api/controllers"
	beego "github.com/beego/beego/v2/server/web"
)

// RegisterTokenRefresh mounts POST /token/refresh. Not in init(): only the service that owns the
// app_refresh_token table (schoolaid-api) calls it; positions and menu only verify tokens.
func RegisterTokenRefresh() {
	beego.Router("/token/refresh", &controllers.TokenRefreshController{})
}
