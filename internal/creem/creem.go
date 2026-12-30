package creem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	LiveAPIBase = "https://api.creem.io"
	TestAPIBase = "https://test-api.creem.io"
)

// Client calls the Creem REST API.
type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
}

// New creates a Creem API client, auto-selecting test or live API base from the key prefix.
func New(apiKey, baseURL string) *Client {
	apiKey = strings.TrimSpace(apiKey)
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		if strings.HasPrefix(apiKey, "creem_test_") {
			baseURL = TestAPIBase
		} else {
			baseURL = LiveAPIBase
		}
	}
	return &Client{
		APIKey:  apiKey,
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

type CheckoutCustomer struct {
	Email string `json:"email,omitempty"`
}

type CreateCheckoutRequest struct {
	ProductID         string            `json:"product_id,omitempty"`
	ProductExternalID string            `json:"product_external_id,omitempty"`
	SuccessURL        string            `json:"success_url,omitempty"`
	Customer          *CheckoutCustomer `json:"customer,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
}

type CheckoutResponse struct {
	ID          string `json:"id"`
	CheckoutURL string `json:"checkout_url"`
	Status      string `json:"status"`
}

func (c *Client) CreateCheckout(ctx context.Context, req CheckoutRequestInput) (CheckoutResponse, error) {
	bodyReq := CreateCheckoutRequest{
		SuccessURL: req.SuccessURL,
		Metadata:   req.Metadata,
	}
	if req.ProductID != "" {
		bodyReq.ProductID = req.ProductID
	} else {
		bodyReq.ProductExternalID = req.ProductExternalID
	}
	if req.CustomerEmail != "" {
		bodyReq.Customer = &CheckoutCustomer{Email: req.CustomerEmail}
	}

	payload, err := json.Marshal(bodyReq)
	if err != nil {
		return CheckoutResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/checkouts", bytes.NewReader(payload))
	if err != nil {
		return CheckoutResponse{}, err
	}
	httpReq.Header.Set("x-api-key", c.APIKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return CheckoutResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return CheckoutResponse{}, fmt.Errorf("creem checkout API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out CheckoutResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return CheckoutResponse{}, fmt.Errorf("decode creem checkout response: %w", err)
	}
	if out.CheckoutURL == "" {
		return CheckoutResponse{}, fmt.Errorf("creem checkout response missing checkout_url")
	}
	return out, nil
}

// CheckoutRequestInput is a convenience struct for creating a Creem checkout session.
type CheckoutRequestInput struct {
	ProductID         string
	ProductExternalID string
	CustomerEmail     string
	SuccessURL        string
	Metadata          map[string]string
}

type BillingPortalResponse struct {
	CustomerPortalLink string `json:"customer_portal_link"`
}

func (c *Client) CreateBillingPortal(ctx context.Context, customerID, subscriptionID string) (BillingPortalResponse, error) {
	reqMap := map[string]string{"customer_id": customerID}
	if subscriptionID != "" {
		reqMap["subscription_id"] = subscriptionID
	}
	payload, err := json.Marshal(reqMap)
	if err != nil {
		return BillingPortalResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/customers/billing", bytes.NewReader(payload))
	if err != nil {
		return BillingPortalResponse{}, err
	}
	httpReq.Header.Set("x-api-key", c.APIKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "hvault/1.0")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return BillingPortalResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return BillingPortalResponse{}, fmt.Errorf("creem billing portal API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var out BillingPortalResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return BillingPortalResponse{}, fmt.Errorf("decode creem billing portal response: %w", err)
	}
	if out.CustomerPortalLink == "" {
		return BillingPortalResponse{}, fmt.Errorf("creem billing portal response missing customer_portal_link")
	}
	return out, nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

// VerifyWebhookSignature validates the HMAC-SHA256 hex creem-signature header against the raw body.
func VerifyWebhookSignature(payload []byte, signature, secret string) bool {
	signature = strings.TrimSpace(signature)
	if signature == "" || secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected))
}
