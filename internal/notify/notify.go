// Package notify sends alerts somewhere a person will see them.
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Notifier interface {
	Send(ctx context.Context, text string) error
}

// Log is used when no Telegram bot is configured, so alerts still show up
// in the logs instead of silently going nowhere.
type Log struct{ Logger *slog.Logger }

func (l Log) Send(_ context.Context, text string) error {
	l.Logger.Warn("alert", "text", text)
	return nil
}

// Telegram posts to a chat through the Bot API.
type Telegram struct {
	Token  string
	ChatID string
	Client *http.Client
	// BaseURL is overridable for tests.
	BaseURL string
}

func NewTelegram(token, chatID string) *Telegram {
	return &Telegram{
		Token:   token,
		ChatID:  chatID,
		Client:  &http.Client{Timeout: 10 * time.Second},
		BaseURL: "https://api.telegram.org",
	}
}

func (t *Telegram) Send(ctx context.Context, text string) error {
	form := url.Values{
		"chat_id":                  {t.ChatID},
		"text":                     {text},
		"parse_mode":               {"HTML"},
		"disable_web_page_preview": {"true"},
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", t.BaseURL, t.Token)

	// A couple of retries: an alert that fails to send is worse than a late one.
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := t.Client.Do(req)
		if err != nil {
			// Never log the URL: it has the bot token in it.
			last = fmt.Errorf("telegram: request failed")
			continue
		}
		var body struct {
			OK          bool   `json:"ok"`
			Description string `json:"description"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if body.OK {
			return nil
		}
		last = fmt.Errorf("telegram: %d %s", resp.StatusCode, body.Description)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != 429 {
			return last // a bad token or chat id won't fix itself
		}
	}
	return last
}
