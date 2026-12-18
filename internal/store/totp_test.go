package store

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPStateLifecycle(t *testing.T) {
	s := newTestStore(t)
	a, err := s.CreateAdmin("ali", "password123", "super", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetTOTPPending(a.ID, "sealed1"); err != nil {
		t.Fatal(err)
	}
	st, err := s.TOTPState(a.ID)
	if err != nil || st.SecretEnc != "sealed1" || st.Enabled {
		t.Fatalf("pending state %+v %v", st, err)
	}
	if err := s.EnableTOTP(a.ID, 100, []string{"h1", "h2"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetAdmin(a.ID)
	if !got.TOTPEnabled {
		t.Fatal("admin not marked 2FA enabled")
	}
	// Setup cannot overwrite the secret of an enabled admin.
	if err := s.SetTOTPPending(a.ID, "other"); err != ErrExists {
		t.Fatalf("overwrite enabled secret: %v", err)
	}
	// Steps are accepted only forward.
	for _, tc := range []struct {
		step int64
		ok   bool
	}{{100, false}, {99, false}, {101, true}, {101, false}} {
		ok, err := s.UseTOTPStep(a.ID, tc.step)
		if err != nil || ok != tc.ok {
			t.Fatalf("step %d: %v %v", tc.step, ok, err)
		}
	}
	if err := s.DisableTOTP(a.ID); err != nil {
		t.Fatal(err)
	}
	st, _ = s.TOTPState(a.ID)
	if st.Enabled || st.SecretEnc != "" {
		t.Fatalf("after disable %+v", st)
	}
	if n, _ := s.RecoveryCodesLeft(a.ID); n != 0 {
		t.Fatalf("recovery codes left after disable: %d", n)
	}
}

func TestRecoveryCodesStore(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("ali", "password123", "super", nil)
	plain, hashes, err := NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 10 || len(hashes) != 10 {
		t.Fatalf("%d codes", len(plain))
	}
	for _, p := range plain {
		if len(strings.ReplaceAll(p, "-", "")) != 10 {
			t.Fatalf("code %q", p)
		}
	}
	if err := s.SetTOTPPending(a.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTOTP(a.ID, 1, hashes); err != nil {
		t.Fatal(err)
	}
	// Lowercase, without the dash: still accepted, once.
	in := strings.ToLower(strings.ReplaceAll(plain[3], "-", ""))
	if ok, err := s.UseRecoveryCode(a.ID, in); err != nil || !ok {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, _ := s.UseRecoveryCode(a.ID, plain[3]); ok {
		t.Fatal("recovery code used twice")
	}
	if ok, _ := s.UseRecoveryCode(a.ID, "AAAAA-AAAAA"); ok {
		t.Fatal("unknown code accepted")
	}
	if n, _ := s.RecoveryCodesLeft(a.ID); n != 9 {
		t.Fatalf("left %d", n)
	}
	// Regenerating invalidates the old set.
	_, h2, _ := NewRecoveryCodes()
	if err := s.ReplaceRecoveryCodes(a.ID, h2); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.UseRecoveryCode(a.ID, plain[0]); ok {
		t.Fatal("old code accepted after regenerate")
	}
}

func TestTOTPFailureLock(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("ali", "password123", "super", nil)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if ok, err := s.ReserveTOTPAttempt(a.ID, now.Add(time.Duration(i)*time.Minute)); err != nil || !ok {
			t.Fatalf("attempt %d: %v %v", i, ok, err)
		}
	}
	last := now.Add(4 * time.Minute)
	if ok, _ := s.ReserveTOTPAttempt(a.ID, last.Add(14*time.Minute)); ok {
		t.Fatal("6th attempt within 15 minutes allowed")
	}
	if ok, _ := s.ReserveTOTPAttempt(a.ID, last.Add(15*time.Minute+time.Second)); !ok {
		t.Fatal("still locked 15 minutes after the last failure")
	}
	// Success clears the counter.
	if err := s.ClearTOTPFailures(a.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if ok, _ := s.ReserveTOTPAttempt(a.ID, last.Add(16*time.Minute)); !ok {
			t.Fatalf("after clear, attempt %d refused", i)
		}
	}
}

func TestPasswordChangeEndsPending2FA(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("ali", "password123", "super", nil)
	if _, err := s.PanelDB.Exec(`INSERT INTO pending_2fa(token_hash, admin_id, expires_at) VALUES('h',?,'2999-01-01T00:00:00Z')`, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminPassword(a.ID, "newpassword1", ""); err != nil {
		t.Fatal(err)
	}
	var n int
	s.PanelDB.QueryRow(`SELECT count(*) FROM pending_2fa`).Scan(&n)
	if n != 0 {
		t.Fatal("pending 2FA login survived the password change")
	}
}
