//go:build integration

package token

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BenMz/base_api/controllers"
	"github.com/beego/beego/v2/client/orm"
	beego "github.com/beego/beego/v2/server/web"
)

// loginFor is a /token login that names an account, from an app build with the version headers.
func loginFor(t *testing.T, username, userID string) (string, envelope) {
	t.Helper()
	form := url.Values{"username": {username}, "password": {"App-pw"}, "user_id": {userID}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-App-Platform", "ios")
	r.Header.Set("X-App-Flavor", "SchoolAid")
	r.Header.Set("X-App-Version", "2.0")
	r.Header.Set("X-App-Build", "7")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token: %d %q", w.Code, w.Body.String())
	}
	return w.Body.String(), e
}

type asked struct {
	userID int64
	client string
}

// checkWith mounts a check that records what it was asked and answers `answer`.
func checkWith(t *testing.T, answer func() bool) *[]asked {
	t.Helper()
	var seen []asked
	controllers.AccountSessionCheck = func(userID int64, client string) bool {
		seen = append(seen, asked{userID, client})
		return answer()
	}
	t.Cleanup(func() { controllers.AccountSessionCheck = nil })
	return &seen
}

func appUsername(t *testing.T) string {
	t.Helper()
	id := appCredential(t)
	var username string
	if err := orm.NewOrm().Raw("SELECT username FROM external_user WHERE id = ?", id).QueryRow(&username); err != nil {
		t.Fatal(err)
	}
	return username
}

func TestWithoutAnAccountCheckEveryNamedAccountGetsItsSession(t *testing.T) {
	_, e := loginFor(t, appUsername(t), "4242")
	if e.Success != 1 || e.Message != "Success" || e.Data == nil || claimsOf(t, e.Data.Token)["user_id"] != float64(4242) {
		t.Fatalf("got %+v", e)
	}
}

func TestAnAllowedAccountGetsItsSession(t *testing.T) {
	seen := checkWith(t, func() bool { return true })
	_, e := loginFor(t, appUsername(t), "4242")
	if e.Success != 1 || e.Data == nil || claimsOf(t, e.Data.Token)["user_id"] != float64(4242) {
		t.Fatalf("got %+v", e)
	}
	if len(*seen) != 1 || (*seen)[0] != (asked{4242, "ios/SchoolAid/2.0+7"}) {
		t.Fatalf("the check was asked %v", *seen)
	}
}

func TestARefusedAccountGetsNoToken(t *testing.T) {
	checkWith(t, func() bool { return false })
	body, e := loginFor(t, appUsername(t), "4242")
	if e.Success != 0 || e.Message != "account_refused" || e.Data != nil {
		t.Fatalf("got %+v", e)
	}
	if strings.Contains(body, "eyJ") {
		t.Fatal("the refusal carries a token")
	}
}

func TestTheAccountCheckIsOnlyForTheAppsNamedAccounts(t *testing.T) {
	seen := checkWith(t, func() bool { return false })
	if _, e := loginFor(t, appUsername(t), "0"); e.Success != 1 || e.Data == nil {
		t.Fatalf("the apps' login without an account: %+v", e)
	}
	_, integrator := credential(t, "App-pw", bcryptOf(t, "App-pw"))
	if _, e := loginFor(t, integrator, "4242"); e.Success != 1 || e.Data == nil {
		t.Fatalf("an integrator's login: %+v", e)
	}
	if len(*seen) != 0 {
		t.Fatalf("the check was asked %v", *seen)
	}
}

func TestAWrongPasswordNeverReachesTheAccountCheck(t *testing.T) {
	seen := checkWith(t, func() bool { return true })
	// the apps' own credential, with another password than the one loginFor sends
	id, username := credential(t, "Other-pw", bcryptOf(t, "Other-pw"))
	_ = beego.AppConfig.Set("appExternalUserId", fmt.Sprint(id))
	t.Cleanup(func() { _ = beego.AppConfig.Set("appExternalUserId", "") })
	if _, e := loginFor(t, username, "4242"); !refusedAsToday(e) {
		t.Fatalf("got %+v", e)
	}
	if len(*seen) != 0 {
		t.Fatalf("the check was asked %v", *seen)
	}
}

func TestACheckThatPanicsRefusesNobody(t *testing.T) {
	checkWith(t, func() bool { panic("no database") })
	_, e := loginFor(t, appUsername(t), "4242")
	if e.Success != 1 || e.Data == nil || e.Data.Token == "" {
		t.Fatalf("got %+v", e)
	}
	if !logged(t, "the service's account check failed: no database") {
		t.Fatal("the failure was not logged")
	}
}
