package bridge

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

// ACPVersion is the ACP the bridge speaks (agentic-commerce-protocol 2026-04-17, openapi.agentic_checkout.yaml).
const ACPVersion = "2026-04-17"

// acpAuth: ACP requires «Authorization: Bearer» and «API-Version»; with no ACPToken the ACP face is off.
func (b *Bridge) acpAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if b.ACPToken == "" {
			http.NotFound(w, r)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(b.ACPToken)) != 1 {
			acpFail(w, http.StatusUnauthorized, "invalid_request", "unauthorized", "A valid bearer token is required.")
			return
		}
		if r.Header.Get("API-Version") == "" {
			acpFail(w, http.StatusBadRequest, "invalid_request", "missing_api_version", "API-Version is required; supported: "+ACPVersion+".")
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Idempotency-Key") == "" {
			acpFail(w, http.StatusBadRequest, "invalid_request", "idempotency_key_required", "Idempotency-Key is required on POST.")
			return
		}
		h(w, r)
	}
}

func acpFail(w http.ResponseWriter, status int, typ, code, msg string) {
	writeJSON(w, status, map[string]any{"type": typ, "code": code, "message": msg})
}

func acpErr(w http.ResponseWriter, err error) {
	var se *StoreError
	switch {
	case errors.Is(err, ErrNotFound):
		acpFail(w, 404, "invalid_request", "not_found", "No such checkout session.")
	case errors.As(err, &se):
		acpFail(w, 422, "invalid_request", se.Code, se.Text)
	case errors.Is(err, ErrInvalid):
		acpFail(w, 422, "invalid_request", "invalid", err.Error())
	default:
		acpFail(w, 502, "service_unavailable", "store_unavailable", err.Error())
	}
}

type acpIn struct {
	LineItems []struct {
		ID       string `json:"id"`
		Quantity int    `json:"quantity"`
	} `json:"line_items"`
	Buyer *struct {
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		Email     string `json:"email"`
		Phone     string `json:"phone_number"`
	} `json:"buyer"`
	FulfillmentDetails *struct {
		Name    string `json:"name"`
		Phone   string `json:"phone_number"`
		Email   string `json:"email"`
		Address *struct {
			LineOne    string `json:"line_one"`
			LineTwo    string `json:"line_two"`
			City       string `json:"city"`
			State      string `json:"state"`
			Country    string `json:"country"`
			PostalCode string `json:"postal_code"`
		} `json:"address"`
	} `json:"fulfillment_details"`
}

func (a acpIn) input() Input {
	var in Input
	for _, l := range a.LineItems {
		in.Items = append(in.Items, Want{ProductID: l.ID, Quantity: l.Quantity})
	}
	if a.Buyer != nil {
		in.Buyer = &Buyer{Email: a.Buyer.Email, Phone: a.Buyer.Phone, Name: joinName(a.Buyer.FirstName, a.Buyer.LastName)}
	}
	if f := a.FulfillmentDetails; f != nil {
		if in.Buyer == nil && (f.Email != "" || f.Phone != "") {
			in.Buyer = &Buyer{Email: f.Email, Phone: f.Phone, Name: f.Name}
		}
		if f.Address != nil && f.Address.LineOne != "" {
			line := f.Address.LineOne
			if f.Address.LineTwo != "" {
				line += ", " + f.Address.LineTwo
			}
			in.Address = &Address{Line: line, City: f.Address.City, Region: f.Address.State, Postcode: f.Address.PostalCode, Country: f.Address.Country}
		}
	}
	return in
}

func (b *Bridge) acpSession(c *Checkout) map[string]any {
	cur := strings.ToLower(c.Currency)
	lines := []any{}
	var sub int64
	for _, l := range c.Lines {
		sub += l.Total
		lines = append(lines, map[string]any{"id": l.ID, "item": map[string]any{"id": l.ProductID, "name": l.Title, "unit_amount": l.Unit}, "quantity": l.Quantity,
			"name": l.Title, "unit_amount": l.Unit, "totals": []any{map[string]any{"type": "subtotal", "display_text": "Subtotal", "amount": l.Total}}})
	}
	out := map[string]any{
		"id": c.ID, "status": c.Status, "currency": cur, "line_items": lines, "capabilities": map[string]any{},
		"totals":              []any{map[string]any{"type": "subtotal", "display_text": "Subtotal", "amount": sub}, map[string]any{"type": "total", "display_text": "Total", "amount": c.Total}},
		"fulfillment_options": []any{}, "messages": []any{}, "links": []any{map[string]any{"type": "terms_of_use", "url": b.storeOrigin()}},
	}
	if t := mappedTotals(c, true); t != nil {
		out["totals"] = t // the store's own discount, delivery and tax lines (DCP §9.3)
	}
	if c.Buyer.Email != "" {
		out["buyer"] = map[string]any{"email": c.Buyer.Email, "first_name": c.Buyer.Name, "phone_number": c.Buyer.Phone}
	}
	if c.Address.Line != "" {
		out["fulfillment_details"] = map[string]any{"name": c.Buyer.Name, "address": map[string]any{"line_one": c.Address.Line, "city": c.Address.City, "state": c.Address.Region, "postal_code": c.Address.Postcode, "country": c.Address.Country}}
	}
	if c.Status == "requires_escalation" || c.Status == "complete_in_progress" {
		out["continue_url"] = b.ContinueURL(c.ID)
		out["messages"] = []any{map[string]any{"type": "info", "content_type": "plain",
			"content": "The buyer confirms with the code the store sends and pays on the store's own page: open continue_url."}}
	}
	if c.Order != "" {
		out["order"] = map[string]any{"id": c.Order, "checkout_session_id": c.ID}
	}
	return out
}

func (b *Bridge) acpCreate(w http.ResponseWriter, r *http.Request) {
	var in acpIn
	if err := readJSON(r, &in); err != nil {
		acpErr(w, errors.Join(ErrInvalid, err))
		return
	}
	c, err := b.Create(r.Context(), in.input())
	if err != nil {
		acpErr(w, err)
		return
	}
	writeJSON(w, 201, b.acpSession(c))
}

func (b *Bridge) acpGet(w http.ResponseWriter, r *http.Request) {
	c, err := b.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		acpErr(w, err)
		return
	}
	writeJSON(w, 200, b.acpSession(c))
}

func (b *Bridge) acpUpdate(w http.ResponseWriter, r *http.Request) {
	var in acpIn
	if err := readJSON(r, &in); err != nil {
		acpErr(w, errors.Join(ErrInvalid, err))
		return
	}
	c, err := b.Update(r.Context(), r.PathValue("id"), in.input())
	if err != nil {
		acpErr(w, err)
		return
	}
	writeJSON(w, 200, b.acpSession(c))
}

func (b *Bridge) acpComplete(w http.ResponseWriter, r *http.Request) {
	c, err := b.Complete(r.Context(), r.PathValue("id"))
	if err != nil {
		acpErr(w, err)
		return
	}
	writeJSON(w, 200, b.acpSession(c))
}

func (b *Bridge) acpCancel(w http.ResponseWriter, r *http.Request) {
	c, err := b.Cancel(r.Context(), r.PathValue("id"))
	if err != nil {
		acpErr(w, err)
		return
	}
	writeJSON(w, 200, b.acpSession(c))
}
