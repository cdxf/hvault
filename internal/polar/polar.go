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
