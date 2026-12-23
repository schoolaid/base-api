//go:build integration

package token

import (
	"context"
	"testing"
	"time"

	"github.com/BenMz/base_api/models"
	"github.com/beego/beego/v2/client/orm"
)

// The legacy session count reads app_refresh_token: with that table locked, the login still answers.
func TestALoginAnswersWhileTheSessionsTableIsLocked(t *testing.T) {
	old := models.LegacySessionSetting
	models.LegacySessionSetting = func() string { return "log" }
	t.Cleanup(func() { models.LegacySessionSetting = old })
	username := appUsername(t)

	db, err := orm.GetDB()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "LOCK TABLES app_refresh_token WRITE"); err != nil {
		t.Fatal(err)
	}
	unlock := func() { _, _ = conn.ExecContext(context.Background(), "UNLOCK TABLES") }
	defer unlock()

	answered := make(chan envelope, 1)
	go func() {
		defer close(answered) // loginFor's Fatalf ends only this goroutine
		_, e := loginFor(t, username, "4242")
		answered <- e
	}()
	select {
	case e := <-answered:
		if e.Success != 1 || e.Data == nil || e.Data.Token == "" {
			t.Fatalf("got %+v", e)
		}
		waitUntilALookupIsHeld(t)
	case <-time.After(5 * time.Second):
		unlock() // let the login end before the test does
		<-answered
		t.Fatal("the login waited for the locked table")
	}
}

// waitUntilALookupIsHeld: the login did start its count, and the lock is what holds it.
func waitUntilALookupIsHeld(t *testing.T) {
	t.Helper()
	const held = "SELECT COUNT(*) FROM information_schema.processlist WHERE id <> CONNECTION_ID() " +
		"AND info LIKE '%FROM app_refresh_token WHERE user_id%' AND state LIKE 'Waiting for table%'"
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var n int
		if err := orm.NewOrm().Raw(held).QueryRow(&n); err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			return
		}
	}
	t.Fatal("no lookup is waiting for the locked table: the login counted nothing")
}
