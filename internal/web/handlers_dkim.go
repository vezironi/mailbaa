package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/dkim"
	"mailbaa/internal/dnscheck"
	"mailbaa/internal/dnsplan"
	"mailbaa/internal/store"
)

// DKIM rotation: rotate creates a pending key (never signed with), the
// user publishes its TXT record, activate checks DNS and only then makes it
// the signing key (the old one is retired), cleanup deletes the TXT records
// of keys retired at least dkimCleanupAge ago.

// dkimCleanupAge is how long a retired key's record stays in DNS before
// mailbaa offers to delete it (mail signed with it may still be verified).
const dkimCleanupAge = 7 * 24 * time.Hour

// dkimDeleter is the Cloudflare access of the DKIM cleanup, the only place
// mailbaa deletes DNS records. The wizard's dnsProvider has no delete.
type dkimDeleter interface {
	FindZone(ctx context.Context, domain string) (cloudflare.Zone, error)
	ListRecords(ctx context.Context, zoneID, name string) ([]cloudflare.Record, error)
	DeleteRecord(ctx context.Context, zoneID, recordID string) error
}

type dkimPendingView struct {
	Selector string
	Records  []dnsRecord
}

type dkimRetiredView struct {
	Selector string
	Names    []string // record names that may be deleted now
}

// dkimNames returns the names the domain signs as: the domain, then its
// active domain aliases.
func (s *Server) dkimNames(d store.Domain) ([]string, error) {
	names := []string{d.Name}
	das, err := s.store.ListDomainAliases(d.ID)
	if err != nil {
		return nil, err
	}
	for _, da := range das {
		if da.Active {
			names = append(names, da.Name)
		}
	}
	return names, nil
}

// allDKIMNames is dkimNames plus inactive aliases (old records may exist
// there too); used only to look for records to clean up.
func (s *Server) allDKIMNames(d store.Domain) ([]string, error) {
	names := []string{d.Name}
	das, err := s.store.ListDomainAliases(d.ID)
	if err != nil {
		return nil, err
	}
	for _, da := range das {
		names = append(names, da.Name)
	}
	return names, nil
}

// cleanupKeys returns the retired keys old enough to have their records
// deleted.
func (s *Server) cleanupKeys(domainID int64) ([]store.DKIMKeyInfo, error) {
	ret, err := s.store.RetiredDKIMKeys(domainID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var out []store.DKIMKeyInfo
	for _, k := range ret {
		if k.CleanedAt.IsZero() && !k.RetiredAt.IsZero() && now.Sub(k.RetiredAt) >= dkimCleanupAge && k.PublicB64 != "" {
			out = append(out, k)
		}
	}
	return out, nil
}

// dkimView fills the DKIM rotation part of the domain page.
func (s *Server) dkimView(r *http.Request, d store.Domain, page *domainPage) error {
	// Names a cleanup could not search (?nozone=), only this domain's own.
	if nz := r.URL.Query()["nozone"]; len(nz) > 0 {
		names, err := s.allDKIMNames(d)
		if err != nil {
			return err
		}
		for _, n := range nz {
			for _, own := range names {
				if strings.EqualFold(n, own) {
					page.DKIMNoZone = append(page.DKIMNoZone, own)
					break
				}
			}
		}
	}
	sel, pub, ok, err := s.store.PendingDKIMKey(d.ID)
	if err != nil {
		return err
	}
	if ok {
		names, err := s.dkimNames(d)
		if err != nil {
			return err
		}
		pv := &dkimPendingView{Selector: sel}
		for _, n := range names {
			pv.Records = append(pv.Records, dnsRecord{sel + "._domainkey." + n, "TXT", dkim.TXTValue(pub)})
		}
		page.DKIMPending = pv
	}
	keys, err := s.cleanupKeys(d.ID)
	if err != nil || len(keys) == 0 {
		return err
	}
	names, err := s.allDKIMNames(d)
	if err != nil {
		return err
	}
	for _, k := range keys {
		v := dkimRetiredView{Selector: k.Selector}
		for _, n := range names {
			v.Names = append(v.Names, k.Selector+"._domainkey."+n)
		}
		page.DKIMRetired = append(page.DKIMRetired, v)
	}
	a, _ := adminFrom(r)
	page.Tokens, err = s.store.ListCFTokens(a.ID)
	return err
}

// dkimDomain authorizes the domain of a DKIM POST, parses the form and
// takes the domain's DKIM lock. On false the response has been written.
func (s *Server) dkimDomain(w http.ResponseWriter, r *http.Request) (store.Domain, func(), bool) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return d, nil, false
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return d, nil, false
	}
	unlock, ok := s.lockApply(fmt.Sprintf("dkim:%d", d.ID))
	if !ok {
		redirect(w, r, domainURL(d.ID)+"?warn=dkim_busy#dkim")
		return d, nil, false
	}
	return d, unlock, true
}

// POST /domains/{id}/dkim/create — give a domain without an active key one
// (its creation failed when the domain was created). An existing active key
// is kept.
func (s *Server) handleDKIMCreate(w http.ResponseWriter, r *http.Request) {
	d, unlock, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	defer unlock()
	to := domainURL(d.ID)
	if err := dkim.EnsureForDomain(s.store, s.cfg.DKIMDir, d.ID); err != nil {
		log.Printf("web: dkim for %s: %v", d.Name, err)
		to += "?warn=dkim"
	}
	redirect(w, r, to+"#dkim")
}

// POST /domains/{id}/dkim/rotate — create the pending key (or keep the
// existing one). Nothing is written for signing.
func (s *Server) handleDKIMRotate(w http.ResponseWriter, r *http.Request) {
	d, unlock, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	defer unlock()
	_, err := dkim.Rotate(s.store, d.ID, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: "dns.dkim_missing"})
		return
	case errors.Is(err, dkim.ErrNoSelector):
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: "dkim.error.no_selector"})
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, domainURL(d.ID)+"#dkim")
}

// POST /domains/{id}/dkim/activate — only when the pending key's TXT record
// is visible in DNS for the domain and for every active alias whose DNS
// already has the current key; then the signing files are rewritten.
func (s *Server) handleDKIMActivate(w http.ResponseWriter, r *http.Request) {
	d, unlock, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	defer unlock()
	sel, pub, ok, err := s.store.PendingDKIMKey(d.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: "dkim.error.no_pending"})
		return
	}
	names, err := s.dkimNames(d)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	oldSel, oldPub, err := s.store.ActiveDKIMKey(d.ID)
	if errors.Is(err, store.ErrNotFound) {
		oldSel, err = "", nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	defer cancel()
	// Any lookup that fails refuses the activation: an unknown answer is
	// never taken as "published" nor as "alias not using DKIM".
	lookupFailed := func() {
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: "dkim.error.lookup_failed"})
	}
	for i, n := range names {
		// An alias that never published the current key is not made
		// worse by switching; the domain itself is always required.
		if i > 0 {
			if oldSel == "" {
				continue
			}
			had, err := dnscheck.DKIMPublished(ctx, s.cfg.Resolver, n, oldSel, oldPub)
			if err != nil {
				lookupFailed()
				return
			}
			if !had {
				continue
			}
		}
		ok, err := dnscheck.DKIMPublished(ctx, s.cfg.Resolver, n, sel, pub)
		if err != nil {
			lookupFailed()
			return
		}
		if !ok {
			s.renderDomain(w, r, http.StatusUnprocessableEntity, d,
				domainPage{Error: "dkim.error.not_published", ErrorArg: sel + "._domainkey." + n})
			return
		}
	}
	if err := s.store.ActivateDKIMKey(d.ID, sel, s.now()); err != nil {
		s.serverError(w, r, err)
		return
	}
	// The DB is the source of truth: on a write failure the files are
	// rewritten on the next change or at startup.
	if err := dkim.WriteFiles(s.cfg.DKIMDir, s.store); err != nil {
		log.Printf("web: dkim files after activating %s on %s: %v", sel, d.Name, err)
		redirect(w, r, domainURL(d.ID)+"?warn=dkim#dkim")
		return
	}
	redirect(w, r, domainURL(d.ID)+"#dkim")
}

// POST /domains/{id}/dkim/cleanup — delete, with the admin's own token, the
// TXT records of keys retired at least dkimCleanupAge ago. A record is
// deleted only if its name is exactly <retired selector>._domainkey.<domain
// or alias> and its p= is that retired key; anything else is left alone.
func (s *Server) handleDKIMCleanup(w http.ResponseWriter, r *http.Request) {
	d, unlock, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	defer unlock()
	prov, _, ok := s.providerFor(w, r)
	if !ok {
		return
	}
	del, ok := prov.(dkimDeleter)
	if !ok {
		s.serverError(w, r, errors.New("dns provider cannot delete records"))
		return
	}
	keys, err := s.cleanupKeys(d.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	names, err := s.allDKIMNames(d)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	a, _ := adminFrom(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), dnsTimeout)
	defer cancel()
	deleted, failed := 0, 0
	selFailed := map[string]bool{} // selectors not verified clean on some name
	var noZone []string
	for _, n := range names {
		if len(keys) == 0 {
			break
		}
		zone, err := del.FindZone(ctx, n)
		if err != nil {
			// Not verified: no selector is marked cleaned unless every
			// name was searched. A zone missing from this account (wrong
			// token, other DNS provider) is reported for a manual check.
			for _, k := range keys {
				selFailed[k.Selector] = true
			}
			if errors.Is(err, cloudflare.ErrZoneNotFound) {
				noZone = append(noZone, n)
			} else {
				log.Printf("web: dkim cleanup %s: find zone %s: %v", d.Name, n, err)
				failed++
			}
			continue
		}
		for _, k := range keys {
			name := k.Selector + "._domainkey." + n
			want := strings.Join(strings.Fields(k.PublicB64), "")
			recs, err := del.ListRecords(ctx, zone.ID, name)
			if err != nil {
				log.Printf("web: dkim cleanup %s: list %s: %v", d.Name, name, err)
				failed++
				selFailed[k.Selector] = true
				continue
			}
			for _, rec := range recs {
				if !strings.EqualFold(rec.Type, "TXT") || !strings.EqualFold(strings.TrimSuffix(rec.Name, "."), name) ||
					rec.ID == "" || dnsplan.DKIMKey(rec.Content) != want {
					continue
				}
				result := "ok"
				if err := del.DeleteRecord(ctx, zone.ID, rec.ID); err != nil {
					result = "err"
					var ae *cloudflare.APIError
					if errors.As(err, &ae) {
						result = fmt.Sprintf("err %d", ae.Code)
					}
					failed++
					selFailed[k.Selector] = true
				} else {
					deleted++
				}
				s.logApply(a.Username, d.Name, "TXT", name, "delete", result)
			}
		}
	}
	// A selector with no failure on any name has no record of ours left
	// in this account: stop offering its cleanup.
	for _, k := range keys {
		if selFailed[k.Selector] {
			continue
		}
		if err := s.store.MarkDKIMCleaned(d.ID, k.Selector, s.now()); err != nil {
			log.Printf("web: dkim cleanup %s: mark %s cleaned: %v", d.Name, k.Selector, err)
		}
	}
	warn := "dkim_cleanup_none"
	switch {
	case failed > 0:
		warn = "dkim_cleanup_failed"
	case len(noZone) > 0:
		warn = "dkim_cleanup_unverified"
	case deleted > 0:
		warn = "dkim_cleaned"
	}
	q := url.Values{"warn": {warn}}
	if len(noZone) > 0 {
		q["nozone"] = noZone
	}
	redirect(w, r, domainURL(d.ID)+"?"+q.Encode()+"#dkim")
}
