package routers

import (
    "github.com/BenMz/base_api/controllers"
    "github.com/BenMz/base_api/models"
    beego "github.com/beego/beego/v2/server/web"
)

func init() {
    beego.Router("/token", &controllers.AuthController{});
    // PR 5 step 1e checks every pod's mode in its start-up log before the plain text is emptied.
    models.LogLoginMode()
}
