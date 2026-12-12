package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

const DefaultModel = "claude-opus-5-5"

type Claude struct {
	Client anthropic.Client
	Model  string
	Effort string
}

func NewClaude(model, effort string, opts ...option.RequestOption) *Claude {
	if model == "" {
		model = DefaultModel
	}
	return &Claude{Client: anthropic.NewClient(opts...), Model: model, Effort: effort}
}

func (c *Claude) Triage(ctx context.Context, in Incident) (Result, Usage, error) {
	prompt, err := Prompt(in)
	if err != nil {
		return Result{}, Usage{}, err
	}
	params := anthropic.BetaMessageNewParams{
		Model:     c.Model,
		MaxTokens: 4000,
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		System:    []anthropic.BetaTextBlockParam{{Text: System}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(prompt))},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(c.Effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: Schema()},
		},
	}
	msg, err := c.Client.Beta.Messages.New(ctx, params)
	if err != nil {
		return Result{}, Usage{Model: c.Model}, err
	}
	use := Usage{
		Model:            string(msg.Model),
		InputTokens:      msg.Usage.InputTokens,
		OutputTokens:     msg.Usage.OutputTokens,
		CacheReadTokens:  msg.Usage.CacheReadInputTokens,
		CacheWriteTokens: msg.Usage.CacheCreationInputTokens,
	}
	if use.Model == "" {
		use.Model = c.Model
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return Result{}, use, ErrDeclined
	case anthropic.BetaStopReasonEndTurn:
	default:
		return Result{}, use, fmt.Errorf("triage: stopped early (%s)", msg.StopReason)
	}
	var text strings.Builder
	for _, b := range msg.Content {
		if t, ok := b.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	var r Result
	if err := json.Unmarshal([]byte(text.String()), &r); err != nil {
		return Result{}, use, fmt.Errorf("triage: reply is not the expected JSON: %w", err)
	}
	return r, use, r.Validate()
}
