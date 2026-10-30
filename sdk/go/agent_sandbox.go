// Package agentsandbox is a dependency-free HTTP client for Agent Sandbox v1.
package agentsandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const ProtocolVersion = "1.0.0"

type Client struct { BaseURL, BearerToken string; HTTPClient *http.Client }
func NewClient(baseURL, token string) (*Client, error) { if strings.TrimSpace(token) == "" { return nil, fmt.Errorf("bearer token is required") }; return &Client{BaseURL: strings.TrimRight(baseURL, "/"), BearerToken: token, HTTPClient: http.DefaultClient}, nil }
func (c *Client) request(method, path string, body any, out any) error {
	var payload *bytes.Reader
	if body == nil { payload = bytes.NewReader(nil) } else { encoded, err := json.Marshal(body); if err != nil { return err }; payload = bytes.NewReader(encoded) }
	req, err := http.NewRequest(method, c.BaseURL+path, payload); if err != nil { return err }
	req.Header.Set("Authorization", "Bearer "+c.BearerToken); req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTPClient.Do(req); if err != nil { return err }; defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 { return fmt.Errorf("sandbox API returned %s", res.Status) }
	if out != nil && res.StatusCode != http.StatusNoContent { return json.NewDecoder(res.Body).Decode(out) }; return nil
}
func (c *Client) Capabilities(out any) error { return c.request(http.MethodGet, "/v1/capabilities", nil, out) }
func (c *Client) CreateSession(agentID string, policy any, out any) error { return c.request(http.MethodPost, "/v1/sessions", map[string]any{"agent_id": agentID, "policy": policy}, out) }
func (c *Client) Spawn(sessionID string, argv []string, cwd string, env map[string]string, tty bool, out any) error { return c.request(http.MethodPost, "/v1/sessions/"+sessionID+"/workloads", map[string]any{"session_id": sessionID, "argv": argv, "cwd": cwd, "environment": env, "tty": tty}, out) }
func (c *Client) PollEvent(sessionID string, out any) error { return c.request(http.MethodGet, "/v1/sessions/"+sessionID+"/events", nil, out) }
func (c *Client) WriteStdin(sessionID string, data []byte) error { return c.request(http.MethodPost, "/v1/sessions/"+sessionID+"/stdin", map[string]any{"bytes": data}, nil) }
func (c *Client) Terminate(sessionID, reason string) error { return c.request(http.MethodPost, "/v1/sessions/"+sessionID+"/terminate", map[string]string{"reason": reason}, nil) }
func (c *Client) ReleaseSession(sessionID string) error { return c.request(http.MethodDelete, "/v1/sessions/"+sessionID, nil, nil) }
