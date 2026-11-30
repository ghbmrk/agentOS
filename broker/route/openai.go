package route

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// openAI speaks the guest's own interface, so it re-encodes the parsed
// request with the route's model and passes responses through, reading
// the usage they report.
type openAI struct{ adapter string }

// OpenAI is the provider for egress.OpenAI's relay (adapter "openai").
func OpenAI() Provider { return openAI{adapter: "openai"} }

func (o openAI) Name() string             { return o.adapter }
func (openAI) Path() string               { return "/v1/chat/completions" }
func (openAI) Headers() map[string]string { return nil }

// openAITypes are the error types the guest gets as sent; any other (such
// as insufficient_quota) is replaced by the status's type.
var openAITypes = map[string]bool{
	"invalid_request_error": true, "authentication_error": true, "permission_error": true,
	"not_found_error": true, "rate_limit_error": true, "server_error": true,
}

// openAICodes are the error codes that describe the guest's own request,
// which its client branches on (it compacts on context_length_exceeded);
// any other code, such as insufficient_quota, is dropped.
var openAICodes = map[string]bool{"context_length_exceeded": true, "rate_limit_exceeded": true}

// Error keeps the status, a type and a code from fixed sets, and replaces
// the provider's message (R7). A body that is not an error object gets the
// status's type and no code.
func (openAI) Error(status int, body []byte) []byte {
	var e struct {
		Error *struct {
			Type string `json:"type"`
			Code any    `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == nil {
		return providerError(status, statusType(status), "")
	}
	typ := e.Error.Type
	if !openAITypes[typ] {
		typ = statusType(status)
	}
	code, _ := e.Error.Code.(string)
	if !openAICodes[code] {
		code = ""
	}
	return providerError(status, typ, code)
}

// Request always asks for usage on streams, so the router can report it;
// Stream drops the usage chunk again if the guest did not ask for it.
func (openAI) Request(req *chatRequest, model string) ([]byte, error) {
	out := *req
	out.Model = model
	if out.Stream {
		out.StreamOptions = &streamOptions{IncludeUsage: true}
	}
	return json.Marshal(out)
}

func (openAI) Response(body []byte, _ string) ([]byte, Usage, error) {
	var r struct {
		Usage   *oaUsage `json:"usage"`
		Choices []struct {
			Message oaDelta `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, Usage{}, fmt.Errorf("provider response is not a completion: %v", err)
	}
	var u Usage
	if r.Usage != nil {
		u = r.Usage.usage()
	}
	for _, c := range r.Choices {
		u.OutputChars += c.Message.chars()
	}
	u.Complete = true
	return body, u, nil
}

// oaDelta is the generated part of a message or stream delta.
type oaDelta struct {
	Content   string     `json:"content"`
	ToolCalls []toolCall `json:"tool_calls"`
}

func (d oaDelta) chars() int64 {
	n := int64(len(d.Content))
	for _, tc := range d.ToolCalls {
		n += int64(len(tc.Function.Arguments))
	}
	return n
}

// Stream passes events through as sent, except the usage-only chunk when
// the guest did not ask for one and an error chunk (R6, R7).
func (openAI) Stream(dst io.Writer, flush func(), src io.Reader, _ string, includeUsage bool) (Usage, error) {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var u Usage
	wrote := false
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			u.Complete = true
			_, err := io.WriteString(dst, "data: [DONE]\n\n")
			flush()
			return u, err
		}
		var c struct {
			Usage   *oaUsage        `json:"usage"`
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				Delta oaDelta `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return u, fmt.Errorf("provider stream: %v", err)
		}
		// An error before anything reached the guest leaves the stream
		// unstarted, so the router can still fail over. A later one ends
		// the stream with a generic error: the provider's wording (quota,
		// billing) describes the owner's account, not the guest's call.
		if len(c.Error) > 0 && string(c.Error) != "null" {
			if !wrote {
				return u, errNotStarted
			}
			_, err := fmt.Fprintf(dst, "data: %s\n\n", apiError("provider stream error", "server_error", ""))
			flush()
			if err != nil {
				return u, err
			}
			var e struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			}
			if json.Unmarshal(c.Error, &e) != nil {
				e.Message = string(c.Error)
			}
			return u, newLateError(e.Type, e.Message)
		}
		for _, ch := range c.Choices {
			u.OutputChars += ch.Delta.chars()
		}
		if c.Usage != nil {
			chars := u.OutputChars
			u = c.Usage.usage()
			u.OutputChars = chars
			if len(c.Choices) == 0 && !includeUsage {
				continue
			}
		}
		wrote = true
		if _, err := fmt.Fprintf(dst, "data: %s\n\n", data); err != nil {
			return u, err
		}
		flush()
	}
	if err := sc.Err(); err != nil {
		return u, err
	}
	return u, io.ErrUnexpectedEOF
}
