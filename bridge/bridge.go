// Package bridge lets a DCP store answer agents that speak UCP (REST), ACP or plain MCP, so an assistant built on
// any of them reaches the store without the store writing a line for it (Sefid decision 0251; Soroush 2026-12-11:
// «همرو انجام بده», after «پل به UCP و ACP و MCP، که ChatGPT و جمنای هم به فروشگاه‌های DCP برسن»).
//
// The bridge is a DCP agent towards the store (its own identity, pinned by the store like any agent) and a UCP, ACP
// and MCP server towards the outside agent. Everything an outside agent asks becomes the store's own DCP tools
// (products.search, products.get, cart.*, signin.*, addresses.add, checkout.start, orders.get). DCP has no
// agent-executed payment: the buyer signs in with the store's own code and pays on the store's own page. So a
// checkout here ends in UCP's and ACP's own «requires_escalation» with a continue_url: a short page of the bridge
// where the buyer types the code the store sent, then goes to the store's pay link.
//
// What the outside agent gets is its own protocol's security, not DCP's: the bridge reads what it carries (it is
// the TLS end of that side). The store side stays sealed.
package bridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sefiddev/dcp/go/oa"
)

// Bridge serves one DCP store under Base.
type Bridge struct {
	Client   *oa.Client // the bridge's DCP agent; the store must accept its identity
	Store    string     // the store's discovery URL (https://shop/.well-known/open-action.json)
	Base     string     // the bridge's public URL for this store, no trailing slash
	Name     string     // the store's name, for the profile and the page; "" takes the document's
	Sessions Sessions   // where checkouts live; nil keeps them in memory
	ACPToken string     // the bearer token ACP agents send (ACP requires one); "" turns the ACP face off
	// OnCall, when set, hears every call to the store: its tool, time and error (nil, a *StoreError or a failure),
	// for the host's metrics and log; never the arguments or the buyer
	OnCall func(ctx context.Context, tool string, took time.Duration, err error)
	Now    func() time.Time

	once     sync.Once
	mem      *MemorySessions
	mu       sync.Mutex
	toolList []oa.ToolDef // the store's tools/list
	toolsAt  time.Time
	forms    map[string]cachedForm  // the store's address form by country
	sent     map[string][]time.Time // codes by contact, the last hour
	cur      string                 // the store's currency, when its prices carry none
	curAt    time.Time
	a2a2     *a2aState // A2A contexts and the messages seen
}

// Checkout is one checkout session, the same for UCP, ACP and MCP.
type Checkout struct {
	ID       string     `json:"id"`
	Status   string     `json:"status"` // incomplete, requires_escalation, complete_in_progress, completed, canceled
	Lines    []Line     `json:"lines"`
	Total    int64      `json:"total"`
	Totals   []Total    `json:"totals,omitempty"` // the store's own typed totals (DCP §9.3), when it gives them
	Currency string     `json:"currency"`
	Buyer    Buyer      `json:"buyer"`
	Address  Address    `json:"address"`
	Order    string     `json:"order,omitempty"`
	Pay      string     `json:"pay,omitempty"`
	Who      *oa.Claims `json:"who,omitempty"`     // the buyer after the store's own sign-in
	Merged   bool       `json:"merged,omitempty"`  // the guest cart moved into the buyer's account
	Codes    int        `json:"codes"`             // sign-in codes asked for this checkout (at most MaxCodes)
	Contact  string     `json:"contact,omitempty"` // the email or phone the last code went to
	Form     string     `json:"form"`              // the continue page's form token
	Note     string     `json:"note,omitempty"`
	Created  time.Time  `json:"created"`
	Updated  time.Time  `json:"updated"`
}

// Total is one of the store's typed totals (DCP total@1): subtotal, discount, delivery, tax, fee, total, ….
type Total struct {
	Type   string `json:"type"`
	Label  string `json:"label,omitempty"`
	Amount int64  `json:"amount"`
}

// Line is one cart line, as the store counted it.
type Line struct {
	ID        string `json:"id"`
	ProductID string `json:"productId"`
	Title     string `json:"title"`
	Quantity  int    `json:"quantity"`
	Unit      int64  `json:"unit"`
	Total     int64  `json:"total"`
}

// Buyer is who the outside agent says buys.
type Buyer struct {
	Email string `json:"email,omitempty"`
	Phone string `json:"phone,omitempty"`
	Name  string `json:"name,omitempty"`
}

// Address is where it goes. Region and City are the store's own names when it publishes its places (Form).
type Address struct {
	Line      string            `json:"line,omitempty"`
	City      string            `json:"city,omitempty"`
	Region    string            `json:"region,omitempty"` // province, state, county
	Postcode  string            `json:"postcode,omitempty"`
	Country   string            `json:"country,omitempty"`
	Recipient string            `json:"recipient,omitempty"` // "" takes the buyer's name
	Phone     string            `json:"phone,omitempty"`     // the recipient's; "" takes the buyer's
	Extra     map[string]string `json:"extra,omitempty"`     // the store's own form keys
}

// Want is one line an outside agent asks for.
type Want struct {
	ProductID string `json:"productId"` // a product's id, or «productId:variantId» for one of its variants
	Quantity  int    `json:"quantity"`
}

// MaxCodes is how many sign-in codes one checkout may ask the store to send; MaxCodesPerContact how many one email
// or phone may get through this bridge in an hour, whatever the checkouts (making many checkouts must not flood a
// phone with messages).
const (
	MaxCodes           = 3
	MaxCodesPerContact = 5
)

// Sessions keeps checkouts between requests. A checkout holds the buyer's contact and address: keep it no longer
// than a day.
type Sessions interface {
	Get(ctx context.Context, id string) (*Checkout, bool)
	Put(ctx context.Context, c *Checkout) error
}

// MemorySessions keeps checkouts in this process, for a day.
type MemorySessions struct {
	mu sync.Mutex
	m  map[string]Checkout
}

func (s *MemorySessions) Get(_ context.Context, id string) (*Checkout, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[id]
	if !ok || time.Since(c.Created) > 24*time.Hour {
		return nil, false
	}
	return &c, true
}

func (s *MemorySessions) Put(_ context.Context, c *Checkout) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]Checkout{}
	}
	s.m[c.ID] = *c
	return nil
}

// Errors an outside agent sees, by kind.
var (
	ErrNotFound    = errors.New("not found")
	ErrInvalid     = errors.New("invalid")
	ErrUnavailable = errors.New("the store did not answer")
	ErrWrongCode   = errors.New("the store did not accept the code")
	ErrCodeGone    = errors.New("the code expired or was tried too many times")
	ErrNotAllowed  = errors.New("the store does not let this account buy this way")
	ErrCodeWait    = errors.New("the store sent a code a moment ago")
	ErrCodeLimit   = errors.New("the store's daily limit of codes for this phone")
)

// StoreError is the store's own «no» (out of stock, a limit), with its words: Code is DCP's reason code (§6.2),
// Store the store's own key when it gave one (Sefid's store profile's «error»: not_allowed, bad_code, …), Field the
// argument it was about.
type StoreError struct{ Code, Text, Store, Field string }

func (e *StoreError) Error() string { return e.Code + ": " + e.Text }

func (b *Bridge) sessions() Sessions {
	if b.Sessions != nil {
		return b.Sessions
	}
	b.once.Do(func() { b.mem = &MemorySessions{} })
	return b.mem
}

func (b *Bridge) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func newID() string {
	var r [16]byte
	_, _ = rand.Read(r[:])
	return hex.EncodeToString(r[:]) // 32 characters: also the store's guest-cart handle (spec §9.1)
}

// ContinueURL is where the buyer finishes a checkout.
func (b *Bridge) ContinueURL(id string) string { return b.Base + "/continue/" + id }

// call runs one store tool; a refusal is a *StoreError, a missing site ErrUnavailable.
func (b *Bridge) call(ctx context.Context, tool string, args any, opts oa.CallOptions) (*oa.Envelope, error) {
	t0 := time.Now()
	e, err := b.callStore(ctx, tool, args, opts)
	if b.OnCall != nil {
		b.OnCall(ctx, tool, time.Since(t0), err)
	}
	return e, err
}

func (b *Bridge) callStore(ctx context.Context, tool string, args any, opts oa.CallOptions) (*oa.Envelope, error) {
	site, err := b.Client.Discover(ctx, b.Store)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	res, err := b.Client.Call(ctx, site, tool, args, opts)
	if err != nil {
		var rpc *oa.RPCError
		if errors.As(err, &rpc) && rpc.Code == -32602 {
			return nil, fmt.Errorf("%w: %s", ErrInvalid, rpc.Message)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if res.ResultType == "input_required" || res.StructuredContent == nil {
		return nil, &StoreError{Code: "input_required", Text: "the store needs more from the buyer"}
	}
	e := res.StructuredContent
	if e.Status == oa.StatusDone {
		if no := storeNo(e.Data); no != nil {
			return e, no
		}
	}
	if e.Status != oa.StatusDone {
		se := &StoreError{Code: e.Status}
		if e.Reason != nil {
			se.Code, se.Text, se.Field = e.Reason.Code, e.Reason.Text, e.Reason.Field
		}
		var d struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(e.Data, &d) == nil {
			se.Store = d.Error
		}
		return e, se
	}
	return e, nil
}

// SiteName is the store's name: Name, or its document's.
func (b *Bridge) SiteName(ctx context.Context) string {
	if b.Name != "" {
		return b.Name
	}
	if s, err := b.Client.Discover(ctx, b.Store); err == nil && s.Doc.Name != "" {
		return s.Doc.Name
	}
	return "Store"
}

// ───── the catalog ─────

// Money is DCP's money@1.
type Money struct {
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
}

// Product is DCP's product@1, the part the bridge passes on.
type Product struct {
	ID         string            `json:"id"`
	Title      string            `json:"title"`
	URL        string            `json:"url,omitempty"`
	Image      string            `json:"image,omitempty"`
	Price      Money             `json:"price"`
	SalePrice  *Money            `json:"salePrice,omitempty"`
	InStock    bool              `json:"inStock"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Variants   []Variant         `json:"variants,omitempty"`
	Variations []Variant         `json:"variations,omitempty"` // Sefid's store profile's name for them
}

// Effective is what the buyer pays for one: the sale price when there is one.
func (p Product) Effective() Money {
	if p.SalePrice != nil && p.SalePrice.Amount > 0 {
		return *p.SalePrice
	}
	return p.Price
}

// Search is products.search.
func (b *Bridge) Search(ctx context.Context, q string, limit int) ([]Product, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	e, err := b.call(ctx, "products.search", map[string]any{"q": q, "limit": limit}, oa.CallOptions{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Products []Product `json:"products"`
	}
	if err := json.Unmarshal(e.Data, &out); err != nil {
		return nil, fmt.Errorf("%w: products.search: %v", ErrUnavailable, err)
	}
	return b.priced(ctx, out.Products), nil
}

// Product is products.get; ErrNotFound when the store has no such product.
func (b *Bridge) Product(ctx context.Context, id string) (*Product, error) {
	e, err := b.call(ctx, "products.get", map[string]any{"id": id}, oa.CallOptions{})
	var se *StoreError
	if errors.As(err, &se) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	// product@1 itself, or Sefid's store profile's {"products": [one]}
	var one struct {
		Product
		Products []Product `json:"products"`
	}
	if json.Unmarshal(e.Data, &one) != nil {
		return nil, ErrNotFound
	}
	p := one.Product
	if len(one.Products) > 0 {
		p = one.Products[0]
	}
	if p.ID == "" {
		return nil, ErrNotFound
	}
	ps := b.priced(ctx, []Product{p})
	return &ps[0], nil
}

// ───── the checkout ─────

// Input is what an outside agent sends to create or change a checkout; nil fields stay as they were.
type Input struct {
	Items   []Want
	Buyer   *Buyer
	Address *Address
}

// Create makes a checkout: the store's guest cart with these lines, and the buyer and address when given.
func (b *Bridge) Create(ctx context.Context, in Input) (*Checkout, error) {
	if len(in.Items) == 0 {
		return nil, fmt.Errorf("%w: no line items", ErrInvalid)
	}
	now := b.now()
	c := &Checkout{ID: newID(), Status: "incomplete", Form: newID(), Created: now, Updated: now}
	return b.apply(ctx, c, in)
}

// Update changes a checkout: new lines replace the cart, a buyer or an address is kept.
func (b *Bridge) Update(ctx context.Context, id string, in Input) (*Checkout, error) {
	c, ok := b.sessions().Get(ctx, id)
	if !ok {
		return nil, ErrNotFound
	}
	if c.Status == "complete_in_progress" || c.Status == "completed" || c.Status == "canceled" {
		return nil, fmt.Errorf("%w: the checkout is %s", ErrInvalid, c.Status)
	}
	return b.apply(ctx, c, in)
}

func (b *Bridge) apply(ctx context.Context, c *Checkout, in Input) (*Checkout, error) {
	if len(in.Items) > 0 {
		if err := b.fill(ctx, c, in.Items); err != nil {
			return nil, err
		}
	}
	if in.Buyer != nil {
		if in.Buyer.Email != "" {
			c.Buyer.Email = in.Buyer.Email
		}
		if in.Buyer.Phone != "" {
			c.Buyer.Phone = in.Buyer.Phone
		}
		if in.Buyer.Name != "" {
			c.Buyer.Name = in.Buyer.Name
		}
	}
	if in.Address != nil && in.Address.Line != "" {
		// the store's own names for its places when they fit (the buyer's page asks again for what does not)
		c.Address, _ = b.Form(ctx, in.Address.Country).Fit(*in.Address)
	}
	// ready to hand over once the buyer can be reached and the parcel has somewhere to go; the store's own sign-in
	// and pay page come next, on the buyer's side (UCP's and ACP's «requires_escalation»)
	if (c.Buyer.Email != "" || c.Buyer.Phone != "") && c.Address.Line != "" {
		c.Status = "requires_escalation"
	}
	c.Updated = b.now()
	if err := b.sessions().Put(ctx, c); err != nil {
		return nil, err
	}
	return c, nil
}

// fill puts these lines in the store's guest cart (one call when the store takes «items», spec §9.1) and copies
// the cart the store counted.
func (b *Bridge) fill(ctx context.Context, c *Checkout, items []Want) error {
	opts := oa.CallOptions{Guest: c.ID}
	if c.Who != nil && c.Merged { // signed in but not yet merged: the lines are still in the guest cart
		opts = oa.CallOptions{Identity: c.Who}
	}
	if _, err := b.call(ctx, "cart.clear", nil, opts); err != nil {
		return err
	}
	var lines []map[string]any
	sefid := b.sefidStore(ctx)
	for _, w := range items {
		if w.ProductID == "" || w.Quantity <= 0 {
			return fmt.Errorf("%w: a line needs an id and a quantity above 0", ErrInvalid)
		}
		line := map[string]any{"productId": w.ProductID, "quantity": w.Quantity}
		if pid, vid, ok := strings.Cut(w.ProductID, ":"); ok && pid != "" && vid != "" {
			// a variant as the UCP face names it (ucpProduct): the store's own field for it
			line["productId"] = pid
			if sefid {
				line["variationId"] = vid
			} else {
				line["variantId"] = vid
			}
		}
		lines = append(lines, line)
	}
	var e *oa.Envelope
	var err error
	if len(lines) > 1 && b.takesItems(ctx) {
		e, err = b.call(ctx, "cart.add", map[string]any{"items": lines}, opts)
	} else {
		// spec §9.1: «an agent MUST NOT send items to one that does not» declare it; one line a call
		for _, l := range lines {
			if e, err = b.call(ctx, "cart.add", l, opts); err != nil {
				break
			}
		}
	}
	if err != nil {
		return err
	}
	return copyCart(c, e.Data)
}

// takesItems says whether the store's cart.add declares «items» in its inputSchema (asked once an hour).
func (b *Bridge) takesItems(ctx context.Context) bool {
	for _, t := range b.toolDefs(ctx) {
		if t.Name != "cart.add" {
			continue
		}
		var sc struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		_ = json.Unmarshal(t.InputSchema, &sc)
		_, ok := sc.Properties["items"]
		return ok
	}
	return false
}

func copyCart(c *Checkout, data json.RawMessage) error {
	var cart struct {
		Lines []struct {
			LineID    string `json:"lineId"`
			ProductID string `json:"productId"`
			Title     string `json:"title"`
			Name      string `json:"name"` // Sefid's store profile
			Quantity  int    `json:"quantity"`
			Price     Money  `json:"price"`
			Total     Money  `json:"total"`
		} `json:"lines"`
		Total    Money   `json:"total"`
		Totals   []Total `json:"totals"`
		Currency string  `json:"currency"` // Sefid's store profile keeps it here
	}
	if err := json.Unmarshal(data, &cart); err != nil {
		return fmt.Errorf("%w: the cart is not cart@1", ErrUnavailable)
	}
	c.Lines = c.Lines[:0]
	for _, l := range cart.Lines {
		title := l.Title
		if title == "" {
			title = l.Name
		}
		c.Lines = append(c.Lines, Line{ID: l.LineID, ProductID: l.ProductID, Title: title, Quantity: l.Quantity, Unit: l.Price.Amount, Total: l.Total.Amount})
	}
	c.Total, c.Currency, c.Totals = cart.Total.Amount, cart.Total.Currency, cart.Totals
	if c.Currency == "" {
		c.Currency = cart.Currency
	}
	return nil
}

// Get gives a checkout; once an order was made, the store is asked how it stands (paid is «completed»).
func (b *Bridge) Get(ctx context.Context, id string) (*Checkout, error) {
	c, ok := b.sessions().Get(ctx, id)
	if !ok {
		return nil, ErrNotFound
	}
	if c.Status == "complete_in_progress" && c.Order != "" && c.Who != nil {
		if e, err := b.call(ctx, "orders.get", map[string]any{"id": c.Order}, oa.CallOptions{Identity: c.Who}); err == nil {
			var o struct {
				Status string `json:"status"`
				Orders []struct {
					Status string `json:"status"`
				} `json:"orders"`
			}
			_ = json.Unmarshal(e.Data, &o)
			if len(o.Orders) > 0 {
				o.Status = o.Orders[0].Status
			}
			if paid(o.Status) {
				c.Status, c.Updated = "completed", b.now()
				_ = b.sessions().Put(ctx, c)
			}
		}
	}
	return c, nil
}

// paid says whether an order@1 status means the money arrived (WooCommerce's and most shops' words).
func paid(s string) bool {
	switch strings.ToLower(s) {
	case "paid", "processing", "completed", "complete", "shipped", "delivered":
		return true
	}
	return false
}

// Complete is what an outside agent calls to place the order. The bridge cannot pay for the buyer (DCP never lets
// an agent pay): the checkout stays «requires_escalation» and the continue_url is where the buyer finishes.
func (b *Bridge) Complete(ctx context.Context, id string) (*Checkout, error) {
	c, err := b.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "incomplete" {
		return nil, fmt.Errorf("%w: give the buyer's email or phone and the address first", ErrInvalid)
	}
	return c, nil
}

// Cancel empties the store's cart for this checkout.
func (b *Bridge) Cancel(ctx context.Context, id string) (*Checkout, error) {
	c, ok := b.sessions().Get(ctx, id)
	if !ok {
		return nil, ErrNotFound
	}
	if c.Status == "completed" {
		return nil, fmt.Errorf("%w: the order is already paid", ErrInvalid)
	}
	opts := oa.CallOptions{Guest: c.ID}
	if c.Who != nil && c.Merged { // signed in but not yet merged: the lines are still in the guest cart
		opts = oa.CallOptions{Identity: c.Who}
	}
	_, _ = b.call(ctx, "cart.clear", nil, opts)
	c.Status, c.Updated = "canceled", b.now()
	return c, b.sessions().Put(ctx, c)
}

// ───── the buyer's side: the store's own sign-in, the address, the pay link ─────

// SendCode asks the store to send the buyer its sign-in code; it gives how many digits the code has.
func (b *Bridge) SendCode(ctx context.Context, c *Checkout, contact string) (int, error) {
	if c.Codes >= MaxCodes {
		return 0, fmt.Errorf("%w: too many codes for this checkout", ErrInvalid)
	}
	args := contactArgs(contact)
	if args == nil {
		return 0, fmt.Errorf("%w: an email or a phone number", ErrInvalid)
	}
	if _, email := args["email"]; email && b.sefidStore(ctx) {
		return 0, fmt.Errorf("%w: this store signs in by phone", ErrInvalid)
	}
	if !b.allowCode(contactKey(contact)) {
		return 0, fmt.Errorf("%w: too many codes for this contact in an hour", ErrInvalid)
	}
	c.Codes++
	_ = b.sessions().Put(ctx, c)
	e, err := b.call(ctx, "signin.start", args, oa.CallOptions{})
	var se *StoreError
	if errors.As(err, &se) {
		c.Codes-- // the store sent nothing
		_ = b.sessions().Put(ctx, c)
		return 0, startError(se)
	}
	if err != nil {
		return 0, err
	}
	var d struct {
		Digits int `json:"digits"`
	}
	_ = json.Unmarshal(e.Data, &d)
	c.Contact = strings.TrimSpace(contact)
	if strings.Contains(c.Contact, "@") {
		c.Buyer.Email = c.Contact
	} else {
		c.Buyer.Phone = c.Contact
	}
	return d.Digits, b.sessions().Put(ctx, c)
}

// contactKey is one person's key for the code limit: an email in lower case, a phone by its last 10 digits (so
// 0912… and +98 912… are the same phone).
func contactKey(contact string) string {
	contact = strings.ToLower(strings.TrimSpace(contact))
	if strings.Contains(contact, "@") {
		return contact
	}
	var d []byte
	for i := 0; i < len(contact); i++ {
		if contact[i] >= '0' && contact[i] <= '9' {
			d = append(d, contact[i])
		}
	}
	if len(d) > 10 {
		d = d[len(d)-10:]
	}
	return "tel:" + string(d)
}

// allowCode counts a code for this contact and says whether it may go (MaxCodesPerContact in an hour).
func (b *Bridge) allowCode(contact string) bool {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == nil {
		b.sent = map[string][]time.Time{}
	}
	recent := b.sent[contact][:0]
	for _, at := range b.sent[contact] {
		if now.Sub(at) < time.Hour {
			recent = append(recent, at)
		}
	}
	if len(recent) >= MaxCodesPerContact {
		b.sent[contact] = recent
		return false
	}
	b.sent[contact] = append(recent, now)
	if len(b.sent) > 50_000 { // a cap: forget contacts whose hour has passed
		for k, v := range b.sent {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= time.Hour {
				delete(b.sent, k)
			}
		}
	}
	return true
}

func contactArgs(contact string) map[string]any {
	contact = strings.TrimSpace(contact)
	switch {
	case strings.Contains(contact, "@") && len(contact) <= 254:
		return map[string]any{"email": contact}
	case len(contact) >= 7 && len(contact) <= 20 && strings.Trim(contact, "+0123456789 ") == "":
		return map[string]any{"phone": strings.ReplaceAll(contact, " ", "")}
	}
	return nil
}

// Finish checks the code with the store and then places the order (Verify, then Place); it gives the store's pay
// link.
func (b *Bridge) Finish(ctx context.Context, c *Checkout, code string) (string, error) {
	if err := b.Verify(ctx, c, code); err != nil {
		return "", err
	}
	return b.Place(ctx, c)
}

// Verify checks the code with the store; the buyer stays signed in on this checkout from then on, so an address
// the store refuses afterwards is fixed without a new code. A refusal says why, in the store's own key: a wrong
// code, a spent or expired one, or an account the store does not let buy this way.
func (b *Bridge) Verify(ctx context.Context, c *Checkout, code string) error {
	args := contactArgs(c.Contact)
	if args == nil {
		return fmt.Errorf("%w: ask for a code first", ErrInvalid)
	}
	args["code"] = latinDigits(strings.TrimSpace(code))
	e, err := b.call(ctx, "signin.verify", args, oa.CallOptions{})
	var se *StoreError
	if errors.As(err, &se) {
		return codeError(se)
	}
	if err != nil {
		return err
	}
	var who oa.Claims
	_ = json.Unmarshal(e.Data, &who)
	// Sefid's store profile answers {"ok": true, "identity": {"externalId"?, "phone"?, …}}
	var wrapped struct {
		Identity struct {
			ExternalID string `json:"externalId"`
			ID         string `json:"id"`
			Phone      string `json:"phone"`
			Email      string `json:"email"`
		} `json:"identity"`
	}
	if json.Unmarshal(e.Data, &wrapped) == nil {
		if who.Sub == "" {
			who.Sub = wrapped.Identity.ExternalID
			if who.Sub == "" {
				who.Sub = wrapped.Identity.ID
			}
		}
		if who.Phone == "" {
			who.Phone = wrapped.Identity.Phone
		}
		if who.Email == "" {
			who.Email = wrapped.Identity.Email
		}
	}
	if who.Sub == "" && who.Phone == "" && who.Email == "" {
		if p, ok := args["phone"].(string); ok {
			who.Phone = p
		} else if m, ok := args["email"].(string); ok {
			who.Email = m
		}
	}
	who.Via = "business"
	c.Who, c.Updated = &who, b.now()
	return b.sessions().Put(ctx, c)
}

// codeError reads the store's «no» to a code. Sefid's store profile names it (not_allowed, expired_code,
// too_many_tries, bad_code); a store that does not is read as a wrong code.
func codeError(se *StoreError) error {
	switch se.Store {
	case "not_allowed":
		return fmt.Errorf("%w: %s", ErrNotAllowed, se.Text)
	case "expired_code", "too_many_tries", "code_expired":
		return fmt.Errorf("%w: %s", ErrCodeGone, se.Text)
	}
	return fmt.Errorf("%w: %s", ErrWrongCode, se.Text)
}

// startError reads the store's «no» to sending a code.
func startError(se *StoreError) error {
	switch se.Store {
	case "cooldown":
		return fmt.Errorf("%w: %s", ErrCodeWait, se.Text)
	case "daily_limit":
		return fmt.Errorf("%w: %s", ErrCodeLimit, se.Text)
	case "bad_phone":
		return fmt.Errorf("%w: %s", ErrInvalid, se.Text)
	case "not_allowed":
		return fmt.Errorf("%w: %s", ErrNotAllowed, se.Text)
	}
	if se.Code == "busy" {
		return fmt.Errorf("%w: %s", ErrUnavailable, se.Text)
	}
	return se
}

// Place moves the guest cart to the signed-in buyer (once), saves the address and starts the store's checkout; it
// gives the store's pay link. The address goes in the store's own form (Form): its places by their ids or names.
func (b *Bridge) Place(ctx context.Context, c *Checkout) (string, error) {
	if c.Who == nil {
		return "", fmt.Errorf("%w: sign in first", ErrInvalid)
	}
	if c.Pay != "" && c.Status == "complete_in_progress" {
		return c.Pay, nil
	}
	who := *c.Who
	me := oa.CallOptions{Identity: &who}
	if !c.Merged {
		if _, err := b.call(ctx, "cart.merge", map[string]any{"guest": c.ID}, me); err != nil {
			return "", err
		}
		c.Merged = true
		_ = b.sessions().Put(ctx, c)
	}
	form := b.Form(ctx, c.Address.Country)
	a, problem := form.Fit(c.Address)
	if problem != nil {
		return "", &AddressError{Problem: *problem}
	}
	c.Address = a
	sent := form.sendable(a)
	if sent["recipient"] == "" && c.Buyer.Name != "" {
		sent["recipient"] = c.Buyer.Name
	}
	if sent["phone"] == "" && c.Buyer.Phone != "" {
		sent["phone"] = c.Buyer.Phone
	}
	if a.Country != "" {
		sent["country"] = a.Country
	}
	if a.Postcode != "" && sent["postcode"] == "" {
		sent["postcode"] = a.Postcode
	}
	var addArgs any
	if b.sefidStore(ctx) {
		// Sefid's store profile: {"fields": {"region"?, "city", "address", "postcode"?, "recipient"?, "phone"?, "country"?}}
		f := map[string]any{}
		for k, v := range sent {
			if k == "line" {
				k = "address"
			}
			f[k] = v
		}
		addArgs = map[string]any{"fields": f}
	} else {
		m := map[string]any{}
		for k, v := range sent {
			m[k] = v
		}
		addArgs = m
	}
	// DCP §13.2 (decision 0256): an address is saved only with a key; the same checkout and the same address give the
	// same key, so a retry saves it once, and a corrected address is a new one
	addOpts := me
	ab, _ := json.Marshal(addArgs)
	sum := sha256.Sum256(append([]byte(c.ID+"\x00address\x00"), ab...))
	addOpts.IdempotencyKey = hex.EncodeToString(sum[:16])
	e, err := b.call(ctx, "addresses.add", addArgs, addOpts)
	var se *StoreError
	if errors.As(err, &se) {
		return "", &AddressError{Store: se}
	}
	if err != nil {
		return "", err
	}
	var list struct {
		Addresses []struct {
			ID      string `json:"id"`
			Line    string `json:"line"`
			Address string `json:"address"` // Sefid's store profile
		} `json:"addresses"`
	}
	_ = json.Unmarshal(e.Data, &list)
	addrID := ""
	for _, x := range list.Addresses {
		if x.Line == a.Line || x.Address == a.Line {
			addrID = x.ID
		}
	}
	if addrID == "" && len(list.Addresses) > 0 {
		addrID = list.Addresses[len(list.Addresses)-1].ID
	}
	if addrID == "" {
		return "", fmt.Errorf("%w: the store kept no address", ErrUnavailable)
	}
	start := map[string]any{"addressId": addrID}
	if b.sefidStore(ctx) {
		start["sefidConversation"] = "dcp-bridge-" + c.ID // the store's own record of where the order came from
	}
	e, err = b.call(ctx, "checkout.start", start, oa.CallOptions{Identity: &who, IdempotencyKey: c.ID})
	if err != nil {
		return "", err
	}
	// order@1 with a pay link, or Sefid's store profile's {"orderId", "total", "currency", "payUrl"}
	var order struct {
		ID       string  `json:"id"`
		OrderID  string  `json:"orderId"`
		Total    Money   `json:"total"`
		Currency string  `json:"currency"`
		PayURL   string  `json:"payUrl"`
		Totals   []Total `json:"totals"`
		Links    []struct {
			URL  string `json:"url"`
			Kind string `json:"kind"`
		} `json:"links"`
	}
	_ = json.Unmarshal(e.Data, &order)
	if order.ID == "" {
		order.ID = order.OrderID
	}
	for _, l := range order.Links {
		if l.Kind == "pay" && strings.HasPrefix(l.URL, "https://") {
			c.Pay = l.URL
		}
	}
	if c.Pay == "" && strings.HasPrefix(order.PayURL, "https://") {
		c.Pay = order.PayURL
	}
	if c.Pay == "" {
		return "", fmt.Errorf("%w: the store gave no pay link", ErrUnavailable)
	}
	c.Order, c.Status, c.Updated = order.ID, "complete_in_progress", b.now()
	if order.Total.Amount > 0 {
		c.Total = order.Total.Amount // the store's own total, shipping included
	}
	if len(order.Totals) > 0 {
		c.Totals = order.Totals
	}
	return c.Pay, b.sessions().Put(ctx, c)
}

// AddressError is an address that does not fit: against the store's form (Problem) before it is sent, or the
// store's own «no» to it (Store).
type AddressError struct {
	Problem Problem
	Store   *StoreError
}

func (e *AddressError) Error() string {
	if e.Store != nil {
		return "the store refused the address: " + e.Store.Error()
	}
	return "the address's " + e.Problem.Field.Key + " is " + e.Problem.Kind
}

func (e *AddressError) Unwrap() error { return ErrInvalid }

// statusOf maps an error to an HTTP status for the REST faces.
func statusOf(err error) int {
	var se *StoreError
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrInvalid), errors.As(err, &se):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusBadGateway
	}
}
