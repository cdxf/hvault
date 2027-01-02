package polar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	LiveAPIBase    = "https://api.polar.sh"
	SandboxAPIBase = "https://sandbox-api.polar.sh"

	webhookTimestampTolerance = 5 * time.Minute
)

// Client calls the Polar.sh REST API.
type Client struct {
	AccessToken string
	BaseURL     string
	HTTPClient  *http.Client
}

// New creates a Polar.sh API client.
func New(accessToken, baseURL string) *Client {
	accessToken = strings.TrimSpace(accessToken)
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = LiveAPIBase
	}
	return &Client{
		AccessToken: accessToken,
		BaseURL:     baseURL,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// CheckoutRequestInput configures a Polar Checkout Session.
type CheckoutRequestInput struct {
	ProductID          string
	CustomerEmail      string
	ExternalCustomerID string
	SuccessURL         string
	EmbedOrigin        string
	Metadata           map[string]string
}

type createCheckoutRequest struct {
	Products           []string          `json:"products"`
	SuccessURL         string            `json:"success_url,omitempty"`
	EmbedOrigin        string            `json:"embed_origin,omitempty"`
	CustomerEmail      string            `json:"customer_email,omitempty"`
	ExternalCustomerID string            `json:"external_customer_id,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

type CheckoutResponse struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Status string `json:"status"`
}

func (c *Client) CreateCheckout(ctx context.Context, req CheckoutRequestInput) (CheckoutResponse, error) {
	bodyReq := createCheckoutRequest{
		Products:           []string{req.ProductID},
		SuccessURL:         req.SuccessURL,
		EmbedOrigin:        req.EmbedOrigin,
		CustomerEmail:      req.CustomerEmail,
		ExternalCustomerID: req.ExternalCustomerID,
		Metadata:           req.Metadata,
	}

	payload, err := json.Marshal(bodyReq)
	if err != nil {
		return CheckoutResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/checkouts/", bytes.NewReader(payload))
	if err != nil {
		return CheckoutResponse{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return CheckoutResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return CheckoutResponse{}, fmt.Errorf("polar checkout API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out CheckoutResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return CheckoutResponse{}, fmt.Errorf("decode polar checkout response: %w", err)
	}
	if out.URL == "" {
		return CheckoutResponse{}, fmt.Errorf("polar checkout response missing url")
	}
	return out, nil
}

func (c *Client) GetCheckout(ctx context.Context, checkoutID string) (CheckoutResponse, error) {
	checkoutID = strings.TrimSpace(checkoutID)
	if checkoutID == "" {
		return CheckoutResponse{}, fmt.Errorf("missing checkout id")
	}
	endpoint := fmt.Sprintf("%s/v1/checkouts/%s", c.BaseURL, url.PathEscape(checkoutID))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return CheckoutResponse{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return CheckoutResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return CheckoutResponse{}, fmt.Errorf("polar get checkout returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out CheckoutResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return CheckoutResponse{}, fmt.Errorf("decode polar checkout: %w", err)
	}
	return out, nil
}

type CustomerSessionResponse struct {
	CustomerPortalURL string `json:"customer_portal_url"`
}

func (c *Client) CreateCustomerPortal(ctx context.Context, customerID, externalCustomerID string) (CustomerSessionResponse, error) {
	reqMap := map[string]string{}
	if strings.TrimSpace(customerID) != "" {
		reqMap["customer_id"] = strings.TrimSpace(customerID)
	} else if strings.TrimSpace(externalCustomerID) != "" {
		reqMap["external_customer_id"] = strings.TrimSpace(externalCustomerID)
	} else {
		return CustomerSessionResponse{}, fmt.Errorf("missing customer identifier")
	}

	payload, err := json.Marshal(reqMap)
	if err != nil {
		return CustomerSessionResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/customer-sessions/", bytes.NewReader(payload))
	if err != nil {
		return CustomerSessionResponse{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return CustomerSessionResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return CustomerSessionResponse{}, fmt.Errorf("polar customer session API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out CustomerSessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return CustomerSessionResponse{}, fmt.Errorf("decode polar customer session response: %w", err)
	}
	if out.CustomerPortalURL == "" {
		return CustomerSessionResponse{}, fmt.Errorf("polar customer session response missing customer_portal_url")
	}
	return out, nil
}

// Order represents a Polar.sh order returned by GET /v1/orders/.
type Order struct {
	ID                 string    `json:"id"`
	CreatedAt          time.Time `json:"created_at"`
	Status             string    `json:"status"`
	Paid               bool      `json:"paid"`
	TotalAmount        int       `json:"total_amount"`
	RefundedAmount     int       `json:"refunded_amount"`
	Currency           string    `json:"currency"`
	InvoiceNumber      string    `json:"invoice_number"`
	IsInvoiceGenerated bool      `json:"is_invoice_generated"`
	Description        string    `json:"description"`
	CustomerID         string    `json:"customer_id"`
	Customer           *struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
	} `json:"customer"`
}

func (c *Client) ListCustomerOrders(ctx context.Context, customerID string, limit int) ([]Order, error) {
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	endpoint := fmt.Sprintf("%s/v1/orders/?customer_id=%s&limit=%d", c.BaseURL, url.QueryEscape(customerID), limit)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("polar list orders returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	var out struct {
		Items []Order `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode polar orders: %w", err)
	}
	return out.Items, nil
}

func (c *Client) GetOrder(ctx context.Context, orderID string) (Order, error) {
	orderID = strings.TrimSpace(orderID)
	if orderID == "" {
		return Order{}, fmt.Errorf("missing order id")
	}
	endpoint := fmt.Sprintf("%s/v1/orders/%s", c.BaseURL, url.PathEscape(orderID))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Order{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return Order{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return Order{}, fmt.Errorf("polar get order returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	var out Order
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Order{}, fmt.Errorf("decode polar order: %w", err)
	}
	return out, nil
}

func (c *Client) GetOrderInvoiceURL(ctx context.Context, orderID string) (string, error) {
	orderID = strings.TrimSpace(orderID)
	if orderID == "" {
		return "", fmt.Errorf("missing order id")
	}
	endpoint := fmt.Sprintf("%s/v1/orders/%s/invoice", c.BaseURL, url.PathEscape(orderID))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("polar get invoice returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode polar invoice response: %w", err)
	}
	if strings.TrimSpace(out.URL) == "" {
		return "", fmt.Errorf("polar invoice response missing url")
	}
	return strings.TrimSpace(out.URL), nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

// Ping verifies Polar API reachability and access token validity using a lightweight read call.
func (c *Client) Ping(ctx context.Context) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/products/?limit=1", nil)
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.AccessToken)
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("polar ping returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return nil
}

// VerifyWebhookSignature validates a Polar.sh Standard Webhooks signature.
// Polar signs "<webhook-id>.<webhook-timestamp>.<rawBody>" with HMAC-SHA256 using the literal UTF-8 bytes
// of the polar_whs_... secret and encodes the signature as "v1,<base64>".
func VerifyWebhookSignature(rawBody []byte, webhookID, webhookTimestamp, webhookSignature, secret string, now time.Time) bool {
	webhookID = strings.TrimSpace(webhookID)
	webhookTimestamp = strings.TrimSpace(webhookTimestamp)
	webhookSignature = strings.TrimSpace(webhookSignature)
	secret = strings.TrimSpace(secret)
	if webhookID == "" || webhookTimestamp == "" || webhookSignature == "" || secret == "" {
		return false
	}

	tsSec, err := strconv.ParseInt(webhookTimestamp, 10, 64)
	if err != nil {
		return false
	}
	if !now.IsZero() {
		diff := math.Abs(float64(now.UTC().Unix() - tsSec))
		if diff > webhookTimestampTolerance.Seconds() {
			return false
		}
	}

	signedContent := webhookID + "." + webhookTimestamp + "." + string(rawBody)

	// Candidate keys: Polar uses literal UTF-8 bytes of the secret string;
	// also accept standardwebhooks base64-encoded "whsec_..." keys as fallback.
	keys := [][]byte{[]byte(secret)}
	if strings.HasPrefix(secret, "whsec_") {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_")); err == nil && len(decoded) > 0 {
			keys = append(keys, decoded)
		}
	}

	// webhook-signature may contain multiple space-separated entries ("v1,<b64> v1,<b64>").
	for _, entry := range strings.Fields(webhookSignature) {
		parts := strings.SplitN(entry, ",", 2)
		if len(parts) != 2 || parts[0] != "v1" {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		for _, key := range keys {
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(signedContent))
			if hmac.Equal(sigBytes, mac.Sum(nil)) {
				return true
			}
		}
	}
	return false
}
