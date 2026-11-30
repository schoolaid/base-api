package refresh_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/BenMz/base_api/controllers"
	"github.com/BenMz/base_api/models"
	"github.com/go-sql-driver/mysql"
)

// The apps forget a credential on 401 and keep it on 503. So 401 only when the credential itself is
// refused; a failure that left it untouched (a lock conflict, a check that couldn't answer) is 503.
func TestOnlyARefusedCredentialIs401(t *testing.T) {
	for _, refused := range []error{
		models.ErrRefreshInvalid, models.ErrRefreshRevoked, models.ErrRefreshExpired,
		models.ErrRefreshReused, models.ErrRefreshSuperseded, models.ErrRefreshRefused,
		fmt.Errorf("wrapped: %w", models.ErrRefreshReused),
	} {
		if got := controllers.RefreshFailureStatus(refused); got != 401 {
			t.Errorf("%v: want 401, got %d", refused, got)
		}
	}
	for name, untouched := range map[string]error{
		"deadlock":          &mysql.MySQLError{Number: 1213, Message: "Deadlock found"},
		"lock wait timeout": &mysql.MySQLError{Number: 1205, Message: "Lock wait timeout exceeded"},
		"wrapped deadlock":  fmt.Errorf("rotate: %w", &mysql.MySQLError{Number: 1213}),
		"check failed":      fmt.Errorf("%w: db blip", models.ErrRefreshCheck),
		"anything else":     errors.New("connection reset"),
	} {
		if got := controllers.RefreshFailureStatus(untouched); got != 503 {
			t.Errorf("%s: want 503 (nothing changed, try again), got %d", name, got)
		}
	}
}
