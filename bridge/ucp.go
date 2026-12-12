package bridge

import (
	"errors"
	"net/http"
	"sort"
)

// UCPVersion is the UCP the bridge speaks (ucp.dev/2026-08-25: schemas/shopping/checkout.json, catalog_search.json,
// catalog_lookup.json, services/shopping/rest.openapi.json).
const UCPVersion = "2026-08-25"

func ucpEnv(status string) map[string]any {
	return map[string]any{"version": UCPVersion, "status": status}
}

func (b *Bridge) ucpProfile(w http.ResponseWriter, r *http.Request) {
	ver := func(spec, schema string) map[string]any {
		return map[string]any{"version": UCPVersion, "spec": "https://ucp.dev/" + UCPVersion + "/specification/" + spec, "schema": "https://ucp.dev/" + UCPVersion + "/schemas/" + schema}
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, 200, map[string]any{"ucp": map[string]any{
		"version": UCPVersion,
		"services": map[string]any{"dev.ucp.shopping": []any{map[string]any{
			"version": UCPVersion, "spec": "https://ucp.dev/" + UCPVersion + "/specification/overview", "transport": "rest",
			"schema": "https://ucp.dev/" + UCPVersion + "/services/shopping/rest.openapi.json", "endpoint": b.Base + "/ucp/v1",
		}, map[string]any{
			"version": UCPVersion, "spec": "https://ucp.dev/" + UCPVersion + "/specification/overview", "transport": "mcp",
			"schema": "https://ucp.dev/" + UCPVersion + "/services/shopping/mcp.openrpc.json", "endpoint": b.Base + "/ucp/mcp",
		}, map[string]any{
			"version": UCPVersion, "spec": "https://ucp.dev/" + UCPVersion + "/specification/overview", "transport": "a2a",
			"endpoint": b.Base + "/.well-known/agent-card.json",
		}}},
		"capabilities": map[string]any{
			"dev.ucp.shopping.checkout":       []any{ver("shopping/checkout", "shopping/checkout.json")},
			"dev.ucp.shopping.catalog.search": []any{ver("shopping/catalog", "shopping/catalog_search.json")},
			"dev.ucp.shopping.catalog.lookup": []any{ver("shopping/catalog", "shopping/catalog_lookup.json")},
		},
		// no payment handler: the buyer pays on the store's own page, reached through continue_url
		"payment_handlers": map[string]any{},
	}, "name": b.SiteName(r.Context())})
}

func ucpFail(w http.ResponseWriter, err error) {
	code, sev := "unavailable", "recoverable"
	var se *StoreError
	switch {
	case errors.Is(err, ErrNotFound):
		code, sev = "not_found", "unrecoverable"
	case errors.As(err, &se):
		code = se.Code
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	}
	writeJSON(w, statusOf(err), map[string]any{"ucp": ucpEnv("error"), "messages": []any{map[string]any{"type": "error", "code": code, "severity": sev, "content": err.Error()}}})
}

func ucpMoney(m Money) map[string]any {
	return map[string]any{"amount": m.Amount, "currency": m.Currency}
}

func ucpProduct(p Product) map[string]any {
	avail := func(in bool) string {
		if in {
			return "in_stock"
		}
		return "out_of_stock"
	}
	base := p.Effective()
	// the product itself is the first variant (a store adds it by its own id); each of its variants is
	// «productId:variantId», which the bridge splits back when it adds to the cart
	vs := []any{map[string]any{"id": p.ID, "title": p.Title, "description": p.Title, "price": ucpMoney(base), "availability": avail(p.InStock)}}
	lo, hi := base, base
	for _, v := range p.Variants {
		title := p.Title
		keys := make([]string, 0, len(v.Attributes))
		for k := range v.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			title += " · " + v.Attributes[k]
		}
		vs = append(vs, map[string]any{"id": p.ID + ":" + v.ID, "title": title, "description": title, "price": ucpMoney(v.Price), "availability": avail(v.InStock)})
		if v.Price.Amount < lo.Amount {
			lo = v.Price
		}
		if v.Price.Amount > hi.Amount {
			hi = v.Price
		}
	}
	out := map[string]any{"id": p.ID, "title": p.Title, "description": p.Title, "price_range": map[string]any{"min": ucpMoney(lo), "max": ucpMoney(hi)}, "variants": vs}
	if p.URL != "" {
		out["url"] = p.URL
	}
	if p.Image != "" {
		out["media"] = []any{map[string]any{"type": "image", "url": p.Image}}
	}
	return out
}

func (b *Bridge) ucpSearch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Query      string `json:"query"`
		Pagination struct {
			Limit int `json:"limit"`
		} `json:"pagination"`
	}
	if readJSON(r, &in) != nil || in.Query == "" {
		ucpFail(w, errors.Join(ErrInvalid, errors.New("query")))
		return
	}
	ps, err := b.Search(r.Context(), in.Query, in.Pagination.Limit)
	if err != nil {
		ucpFail(w, err)
		return
	}
	out := []any{}
	for _, p := range ps {
		out = append(out, ucpProduct(p))
	}
	writeJSON(w, 200, map[string]any{"ucp": ucpEnv("success"), "products": out})
}

func (b *Bridge) ucpLookup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if readJSON(r, &in) != nil || len(in.IDs) == 0 || len(in.IDs) > 20 {
		ucpFail(w, errors.Join(ErrInvalid, errors.New("ids: 1 to 20")))
		return
	}
	out := []any{}
	for _, id := range in.IDs {
		p, err := b.Product(r.Context(), id)
		if errors.Is(err, ErrNotFound) {
			continue // UCP: «may contain fewer items if some identifiers not found»
		}
		if err != nil {
			ucpFail(w, err)
			return
		}
		up := ucpProduct(*p)
		for _, v := range up["variants"].([]any) {
			v.(map[string]any)["inputs"] = []any{map[string]any{"id": id, "match": "exact"}}
		}
		out = append(out, up)
	}
	writeJSON(w, 200, map[string]any{"ucp": ucpEnv("success"), "products": out})
}

func (b *Bridge) ucpProduct(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if readJSON(r, &in) != nil || in.ID == "" {
		ucpFail(w, errors.Join(ErrInvalid, errors.New("id")))
		return
	}
	p, err := b.Product(r.Context(), in.ID)
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ucp": ucpEnv("success"), "product": ucpProduct(*p)})
}

// ucpIn is the part of a UCP checkout the bridge reads.
type ucpIn struct {
	LineItems []struct {
		Item struct {
			ID string `json:"id"`
		} `json:"item"`
		Quantity int `json:"quantity"`
	} `json:"line_items"`
	Buyer *struct {
		Email     string `json:"email"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		Phone     string `json:"phone_number"`
	} `json:"buyer"`
	Fulfillment *struct {
		Methods []struct {
			Destinations []struct {
				Street   string `json:"street_address"`
				City     string `json:"address_locality"`
				Region   string `json:"address_region"`
				Postcode string `json:"postal_code"`
				Country  string `json:"address_country"`
			} `json:"destinations"`
		} `json:"methods"`
	} `json:"fulfillment"`
}

func (u ucpIn) input() Input {
	var in Input
	for _, l := range u.LineItems {
		in.Items = append(in.Items, Want{ProductID: l.Item.ID, Quantity: l.Quantity})
	}
	if u.Buyer != nil {
		in.Buyer = &Buyer{Email: u.Buyer.Email, Phone: u.Buyer.Phone, Name: joinName(u.Buyer.FirstName, u.Buyer.LastName)}
	}
	if u.Fulfillment != nil && len(u.Fulfillment.Methods) > 0 && len(u.Fulfillment.Methods[0].Destinations) > 0 {
		d := u.Fulfillment.Methods[0].Destinations[0]
		in.Address = &Address{Line: d.Street, City: d.City, Region: d.Region, Postcode: d.Postcode, Country: d.Country}
	}
	return in
}

func joinName(first, last string) string {
	if last == "" {
		return first
	}
	if first == "" {
		return last
	}
	return first + " " + last
}

func (b *Bridge) ucpCheckout(c *Checkout) map[string]any {
	lines := []any{}
	for _, l := range c.Lines {
		lines = append(lines, map[string]any{"id": l.ID, "item": map[string]any{"id": l.ProductID, "title": l.Title, "price": l.Unit}, "quantity": l.Quantity,
			"totals": []any{map[string]any{"type": "subtotal", "amount": l.Total}}})
	}
	var sub int64
	for _, l := range c.Lines {
		sub += l.Total
	}
	out := map[string]any{
		"ucp": ucpEnv("success"), "id": c.ID, "status": c.Status, "currency": c.Currency, "line_items": lines,
		"totals":   []any{map[string]any{"type": "subtotal", "amount": sub}, map[string]any{"type": "total", "amount": c.Total}},
		"messages": []any{}, "links": []any{map[string]any{"type": "terms_of_service", "url": b.storeOrigin()}},
		"payment": map[string]any{"instruments": []any{}},
	}
	if t := mappedTotals(c, false); t != nil {
		out["totals"] = t // the store's own discount, delivery and tax lines (DCP §9.3)
	}
	if c.Buyer != (Buyer{}) {
		out["buyer"] = map[string]any{"email": c.Buyer.Email, "first_name": c.Buyer.Name, "phone_number": c.Buyer.Phone}
	}
	switch c.Status {
	case "requires_escalation", "complete_in_progress":
		// UCP: continue_url MUST be given with requires_escalation
		out["continue_url"] = b.ContinueURL(c.ID)
		out["messages"] = []any{map[string]any{"type": "info", "code": "buyer_confirms", "content": "The buyer confirms with the code the store sends and pays on the store's own page: open continue_url."}}
	case "incomplete":
		out["messages"] = []any{map[string]any{"type": "info", "code": "needs_buyer_and_address", "content": "Add the buyer's email or phone and the shipping address."}}
	}
	if c.Order != "" {
		out["order"] = map[string]any{"id": c.Order}
	}
	return out
}

func (b *Bridge) ucpCreate(w http.ResponseWriter, r *http.Request) {
	var in ucpIn
	if err := readJSON(r, &in); err != nil {
		ucpFail(w, errors.Join(ErrInvalid, err))
		return
	}
	c, err := b.Create(r.Context(), in.input())
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 201, b.ucpCheckout(c))
}

func (b *Bridge) ucpGet(w http.ResponseWriter, r *http.Request) {
	c, err := b.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 200, b.ucpCheckout(c))
}

func (b *Bridge) ucpUpdate(w http.ResponseWriter, r *http.Request) {
	var in ucpIn
	if err := readJSON(r, &in); err != nil {
		ucpFail(w, errors.Join(ErrInvalid, err))
		return
	}
	c, err := b.Update(r.Context(), r.PathValue("id"), in.input())
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 200, b.ucpCheckout(c))
}

func (b *Bridge) ucpComplete(w http.ResponseWriter, r *http.Request) {
	c, err := b.Complete(r.Context(), r.PathValue("id"))
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 200, b.ucpCheckout(c))
}

func (b *Bridge) ucpCancel(w http.ResponseWriter, r *http.Request) {
	c, err := b.Cancel(r.Context(), r.PathValue("id"))
	if err != nil {
		ucpFail(w, err)
		return
	}
	writeJSON(w, 200, b.ucpCheckout(c))
}
