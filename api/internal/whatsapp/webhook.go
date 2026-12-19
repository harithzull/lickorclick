package whatsapp

type WebhookPayload struct {
	Object string  `json:"object"`
	Entry  []Entry `json:"entry"`
}

type Entry struct {
	ID      string   `json:"id"`
	Changes []Change `json:"changes"`
}

type Change struct {
	Field string      `json:"field"`
	Value ChangeValue `json:"value"`
}

type ChangeValue struct {
	MessagingProduct string           `json:"messaging_product"`
	Messages         []InboundMessage `json:"messages"`
}

type InboundMessage struct {
	ID        string       `json:"id"`
	From      string       `json:"from"`
	Timestamp string       `json:"timestamp"`
	Type      string       `json:"type"`
	Text      *TextContent `json:"text,omitempty"`
}

type TextContent struct {
	Body string `json:"body"`
}

type ExtractedInbound struct {
	MessageID string
	From      string
	Body      string
}

// ExtractTextMessages pulls all inbound text messages from a Meta Cloud API webhook payload.
func ExtractTextMessages(payload WebhookPayload) []ExtractedInbound {
	var out []ExtractedInbound
	for _, entry := range payload.Entry {
		for _, change := range entry.Changes {
			for _, msg := range change.Value.Messages {
				if msg.Type == "text" && msg.Text != nil && msg.Text.Body != "" {
					out = append(out, ExtractedInbound{
						MessageID: msg.ID,
						From:      msg.From,
						Body:      msg.Text.Body,
					})
				}
			}
		}
	}
	return out
}
