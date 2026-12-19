package whatsapp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Sender interface {
	SendText(ctx context.Context, toPhoneID, replyToMessageID, body string) error
}

type GraphClient struct {
	AccessToken   string
	PhoneNumberID string
	GraphVersion  string
	HTTPClient    *http.Client
	BaseURL       string
}

func NewGraphClient(accessToken, phoneNumberID, graphVersion string) *GraphClient {
	if graphVersion == "" {
		graphVersion = "v21.0"
	}
	return &GraphClient{
		AccessToken:   accessToken,
		PhoneNumberID: phoneNumberID,
		GraphVersion:  graphVersion,
		BaseURL:       "https://graph.facebook.com",
		HTTPClient:    &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *GraphClient) Configured() bool {
	return c.AccessToken != "" && c.PhoneNumberID != ""
}

func (c *GraphClient) SendText(ctx context.Context, toPhoneID, replyToMessageID, body string) error {
	if !c.Configured() {
		return fmt.Errorf("whatsapp graph client not configured (missing WHATSAPP_ACCESS_TOKEN or WHATSAPP_PHONE_NUMBER_ID)")
	}

	payload := map[string]any{
		"messaging_product": "whatsapp",
		"recipient_type":    "individual",
		"to":                toPhoneID,
		"type":              "text",
		"text": map[string]any{
			"preview_url": false,
			"body":        body,
		},
	}
	if replyToMessageID != "" {
		payload["context"] = map[string]string{
			"message_id": replyToMessageID,
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/%s/%s/messages", c.BaseURL, c.GraphVersion, c.PhoneNumberID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("send whatsapp message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("meta graph api error %d: %s", resp.StatusCode, string(errBody))
	}
	return nil
}
