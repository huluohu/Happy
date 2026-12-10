package core

type DDNSCheckReviewDiscard struct {
	ID        string `json:"id"`
	Service   string `json:"service"`
	DueUTC    string `json:"dueUTC"`
	Discarded bool   `json:"discarded"`
}

// DiscardDDNSCheckReview retires only an unconfirmed exact review in RAM.
// It shares the Enable mutex. Once enable wins, use the scheduled Cancel
// route's stricter admission check; this action never claims to stop a timer.
func (g *Gateway) DiscardDDNSCheckReview(p Principal, service, id, dueUTC string) (DDNSCheckReviewDiscard, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		return DDNSCheckReviewDiscard{}, e
	}
	exact := func(review *ddnsCheckConsoleReview) bool {
		if review == nil || !autoHex(id, 48) || review.authority != p.authority {
			return false
		}
		v := review.public
		return v.ID == id && v.Service == service && v.DueUTC == dueUTC
	}
	out := DDNSCheckReviewDiscard{ID: id, Service: service, DueUTC: dueUTC, Discarded: true}
	if exact(g.autoDNSConsoleDiscarded) {
		return out, nil
	}
	if timer := g.autoDNSConsoleTimer; timer != nil && exact(timer.review) {
		return DDNSCheckReviewDiscard{}, fail("auto_check_review_already_enabled")
	}
	if !exact(g.autoDNSConsoleReview) {
		return DDNSCheckReviewDiscard{}, fail("auto_check_review_unavailable")
	}
	g.autoDNSConsoleDiscarded = g.autoDNSConsoleReview
	g.autoDNSConsoleReview = nil
	return out, nil
}
