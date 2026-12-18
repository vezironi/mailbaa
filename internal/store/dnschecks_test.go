package store

import (
	"testing"
	"time"

	"mailbaa/internal/dnscheck"
)

func TestDNSCheckSaveAndLoad(t *testing.T) {
	s := newTestStore(t)
	d, err := s.CreateDomain(Domain{Name: "own.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.LastDNSCheck(d.ID); err != nil || ok {
		t.Fatalf("before any check: ok=%v err=%v", ok, err)
	}
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	r := dnscheck.Report{CheckedAt: at, Items: []dnscheck.Item{{Key: "check.mx", Status: dnscheck.StatusWarn, Detail: "check.mx.other", Found: "a, b"}}}
	if err := s.SaveDNSCheck(d.ID, r); err != nil {
		t.Fatal(err)
	}
	r.Items[0].Status = dnscheck.StatusOK
	r.CheckedAt = at.Add(time.Hour)
	if err := s.SaveDNSCheck(d.ID, r); err != nil { // replaces
		t.Fatal(err)
	}
	got, ok, err := s.LastDNSCheck(d.ID)
	if err != nil || !ok || got.Worst() != dnscheck.StatusOK || !got.CheckedAt.Equal(at.Add(time.Hour)) || len(got.Items) != 1 {
		t.Fatalf("got %+v ok=%v err=%v", got, ok, err)
	}
	var n int
	s.PanelDB.QueryRow(`SELECT count(*) FROM dns_checks`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d rows", n)
	}
	if err := s.DeleteDomain(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.LastDNSCheck(d.ID); ok {
		t.Fatal("check kept after domain delete")
	}
}

func TestServerDNSCheckInSettings(t *testing.T) {
	s := newTestStore(t)
	if _, ok, err := s.LastServerDNSCheck(); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	r := dnscheck.Report{CheckedAt: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC), Items: []dnscheck.Item{{Key: "check.ptr", Status: dnscheck.StatusFail}}}
	if err := s.SaveServerDNSCheck(r); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetSetting("server_dns_check"); err != nil || v == "" {
		t.Fatalf("setting: %q %v", v, err)
	}
	got, ok, err := s.LastServerDNSCheck()
	if err != nil || !ok || got.Worst() != dnscheck.StatusFail {
		t.Fatalf("got %+v %v %v", got, ok, err)
	}
}
