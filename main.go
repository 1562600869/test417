package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Client struct {
	ID           string   `json:"client_id"`
	Secret       string   `json:"client_secret,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	Type         string   `json:"client_type"`
}

type AuthCode struct {
	Code         string
	ClientID     string
	UserID       string
	Scopes       []string
	RedirectURI  string
	ExpiresAt    time.Time
	CodeChallenge string
	CodeChallengeMethod string
	Used         bool
}

type Token struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int
	ExpiresAt    time.Time
	RefreshExpiresAt time.Time
	ClientID     string
	UserID       string
	Scopes       []string
	Revoked      bool
}

var (
	clients      = make(map[string]*Client)
	clientsMutex sync.RWMutex

	authCodes      = make(map[string]*AuthCode)
	authCodesMutex sync.RWMutex

	tokens      = make(map[string]*Token)
	tokensMutex sync.RWMutex

	refreshTokens      = make(map[string]*Token)
	refreshTokensMutex sync.RWMutex
)

const (
	authCodeTTL    = 10 * time.Minute
	accessTokenTTL = 1 * time.Hour
	refreshTokenTTL = 30 * 24 * time.Hour
)

func generateRandomString(length int) string {
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		return ""
	}
	return base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(b)
}

func hashSHA256(data string) string {
	h := sha256.New()
	h.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func containsAll(slice, items []string) bool {
	for _, item := range items {
		if !contains(slice, item) {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, errCode, errDesc string) {
	writeJSON(w, status, map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

func registerClientHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}

	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		Scopes       []string `json:"scopes"`
		ClientType   string   `json:"client_type"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	if len(req.RedirectURIs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "redirect_uris is required")
		return
	}

	if req.ClientType == "" {
		req.ClientType = "confidential"
	}

	if req.ClientType != "confidential" && req.ClientType != "public" {
		writeError(w, http.StatusBadRequest, "invalid_request", "client_type must be confidential or public")
		return
	}

	clientID := generateRandomString(32)
	clientSecret := ""
	if req.ClientType == "confidential" {
		clientSecret = generateRandomString(32)
	}

	client := &Client{
		ID:           clientID,
		Secret:       clientSecret,
		RedirectURIs: req.RedirectURIs,
		Scopes:       req.Scopes,
		Type:         req.ClientType,
	}

	clientsMutex.Lock()
	clients[clientID] = client
	clientsMutex.Unlock()

	response := map[string]interface{}{
		"client_id":              clientID,
		"client_type":            req.ClientType,
		"redirect_uris":          req.RedirectURIs,
		"scopes":                 req.Scopes,
		"client_id_issued_at":    time.Now().Unix(),
	}

	if req.ClientType == "confidential" {
		response["client_secret"] = clientSecret
		response["client_secret_expires_at"] = 0
	}

	writeJSON(w, http.StatusCreated, response)
}

func authorizeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}

	var params url.Values
	if r.Method == http.MethodGet {
		params = r.URL.Query()
	} else {
		r.ParseForm()
		params = r.PostForm
	}

	responseType := params.Get("response_type")
	clientID := params.Get("client_id")
	redirectURI := params.Get("redirect_uri")
	scope := params.Get("scope")
	state := params.Get("state")
	codeChallenge := params.Get("code_challenge")
	codeChallengeMethod := params.Get("code_challenge_method")

	clientsMutex.RLock()
	client, exists := clients[clientID]
	clientsMutex.RUnlock()

	if !exists {
		renderErrorPage(w, http.StatusBadRequest, "invalid_client", "Unknown client ID")
		return
	}

	if redirectURI == "" {
		renderErrorPage(w, http.StatusBadRequest, "invalid_request", "redirect_uri is required")
		return
	}

	if !contains(client.RedirectURIs, redirectURI) {
		renderErrorPage(w, http.StatusBadRequest, "invalid_request", "Invalid redirect_uri")
		return
	}

	if responseType != "code" {
		redirectWithError(w, redirectURI, "unsupported_response_type", "Only code response type is supported", state)
		return
	}

	if client.Type == "public" && codeChallenge == "" {
		redirectWithError(w, redirectURI, "invalid_request", "Public clients require PKCE (code_challenge)", state)
		return
	}

	if codeChallenge != "" && codeChallengeMethod == "" {
		codeChallengeMethod = "plain"
	}

	if codeChallengeMethod != "" && codeChallengeMethod != "plain" && codeChallengeMethod != "S256" {
		redirectWithError(w, redirectURI, "invalid_request", "Unsupported code_challenge_method, use plain or S256", state)
		return
	}

	var scopes []string
	if scope != "" {
		scopes = strings.Split(scope, " ")
	}

	if len(scopes) > 0 && !containsAll(client.Scopes, scopes) {
		redirectWithError(w, redirectURI, "invalid_scope", "Requested scope is not allowed", state)
		return
	}

	if len(scopes) == 0 {
		scopes = client.Scopes
	}

	if r.Method == http.MethodGet {
		renderAuthorizePage(w, client, redirectURI, scopes, state, codeChallenge, codeChallengeMethod)
		return
	}

	decision := params.Get("decision")
	if decision != "approve" {
		redirectWithError(w, redirectURI, "access_denied", "User denied the request", state)
		return
	}

	userID := params.Get("user_id")
	if userID == "" {
		userID = "default-user"
	}

	code := generateRandomString(32)
	authCode := &AuthCode{
		Code:               code,
		ClientID:           clientID,
		UserID:             userID,
		Scopes:             scopes,
		RedirectURI:        redirectURI,
		ExpiresAt:          time.Now().Add(authCodeTTL),
		CodeChallenge:      codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Used:               false,
	}

	authCodesMutex.Lock()
	authCodes[code] = authCode
	authCodesMutex.Unlock()

	redirectURL, _ := url.Parse(redirectURI)
	q := redirectURL.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	redirectURL.RawQuery = q.Encode()

	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

func tokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}

	r.ParseForm()

	grantType := r.PostForm.Get("grant_type")

	switch grantType {
	case "authorization_code":
		handleAuthorizationCode(w, r)
	case "refresh_token":
		handleRefreshToken(w, r)
	default:
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant type")
	}
}

func handleAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	code := r.PostForm.Get("code")
	redirectURI := r.PostForm.Get("redirect_uri")
	codeVerifier := r.PostForm.Get("code_verifier")

	clientID, clientSecret, ok := getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}

	clientsMutex.RLock()
	client, exists := clients[clientID]
	clientsMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Unknown client")
		return
	}

	if client.Type == "confidential" {
		if clientSecret == "" {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Client secret is required for confidential clients")
			return
		}
		if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(clientSecret)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Invalid client secret")
			return
		}
	}

	authCodesMutex.RLock()
	authCode, exists := authCodes[code]
	authCodesMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Invalid authorization code")
		return
	}

	if time.Now().After(authCode.ExpiresAt) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Authorization code expired")
		return
	}

	if authCode.ClientID != clientID {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Authorization code does not belong to this client")
		return
	}

	if authCode.RedirectURI != redirectURI {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Invalid redirect_uri")
		return
	}

	if authCode.CodeChallenge != "" {
		if codeVerifier == "" {
			writeError(w, http.StatusBadRequest, "invalid_grant", "code_verifier is required")
			return
		}

		var expectedChallenge string
		if authCode.CodeChallengeMethod == "S256" {
			expectedChallenge = hashSHA256(codeVerifier)
		} else {
			expectedChallenge = codeVerifier
		}

		if subtle.ConstantTimeCompare([]byte(expectedChallenge), []byte(authCode.CodeChallenge)) != 1 {
			writeError(w, http.StatusBadRequest, "invalid_grant", "Invalid code_verifier")
			return
		}
	}

	authCodesMutex.Lock()
	if authCode.Used {
		authCodesMutex.Unlock()
		writeError(w, http.StatusBadRequest, "invalid_grant", "Authorization code already used (possible replay attack)")
		return
	}
	authCode.Used = true
	authCodesMutex.Unlock()

	issueTokens(w, authCode.ClientID, authCode.UserID, authCode.Scopes)
}

func handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	refreshToken := r.PostForm.Get("refresh_token")
	scope := r.PostForm.Get("scope")

	clientID, clientSecret, ok := getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}

	clientsMutex.RLock()
	client, exists := clients[clientID]
	clientsMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Unknown client")
		return
	}

	if client.Type == "confidential" {
		if clientSecret == "" {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Client secret is required")
			return
		}
		if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(clientSecret)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Invalid client secret")
			return
		}
	}

	refreshTokensMutex.RLock()
	token, exists := refreshTokens[refreshToken]
	refreshTokensMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Invalid refresh token")
		return
	}

	if token.Revoked {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Refresh token revoked")
		return
	}

	if time.Now().After(token.RefreshExpiresAt) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Refresh token expired")
		return
	}

	if token.ClientID != clientID {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Refresh token does not belong to this client")
		return
	}

	var scopes []string
	if scope != "" {
		scopes = strings.Split(scope, " ")
		if !containsAll(token.Scopes, scopes) {
			writeError(w, http.StatusBadRequest, "invalid_scope", "Requested scope exceeds original scope")
			return
		}
	} else {
		scopes = token.Scopes
	}

	accessToken := generateRandomString(32)
	newRefreshToken := generateRandomString(32)
	now := time.Now()

	newToken := &Token{
		AccessToken:      accessToken,
		RefreshToken:     newRefreshToken,
		TokenType:        "Bearer",
		ExpiresIn:        int(accessTokenTTL.Seconds()),
		ExpiresAt:        now.Add(accessTokenTTL),
		RefreshExpiresAt: now.Add(refreshTokenTTL),
		ClientID:         token.ClientID,
		UserID:           token.UserID,
		Scopes:           scopes,
		Revoked:          false,
	}

	tokensMutex.Lock()
	refreshTokensMutex.Lock()
	token.Revoked = true
	tokens[accessToken] = newToken
	refreshTokens[newRefreshToken] = newToken
	refreshTokensMutex.Unlock()
	tokensMutex.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": newRefreshToken,
		"scope":         strings.Join(scopes, " "),
	})
}

func getClientCredentials(r *http.Request) (clientID, clientSecret string, ok bool) {
	if username, password, hasBasic := r.BasicAuth(); hasBasic {
		clientID, _ = url.QueryUnescape(username)
		clientSecret, _ = url.QueryUnescape(password)
		return clientID, clientSecret, true
	}

	clientID = r.PostForm.Get("client_id")
	clientSecret = r.PostForm.Get("client_secret")
	if clientID != "" {
		return clientID, clientSecret, true
	}

	return "", "", false
}

func issueTokens(w http.ResponseWriter, clientID, userID string, scopes []string) {
	accessToken := generateRandomString(32)
	refreshToken := generateRandomString(32)
	now := time.Now()

	token := &Token{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int(accessTokenTTL.Seconds()),
		ExpiresAt:    now.Add(accessTokenTTL),
		RefreshExpiresAt: now.Add(refreshTokenTTL),
		ClientID:     clientID,
		UserID:       userID,
		Scopes:       scopes,
		Revoked:      false,
	}

	tokensMutex.Lock()
	tokens[accessToken] = token
	tokensMutex.Unlock()

	refreshTokensMutex.Lock()
	refreshTokens[refreshToken] = token
	refreshTokensMutex.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": refreshToken,
		"scope":         strings.Join(scopes, " "),
	})
}

func revokeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}

	r.ParseForm()

	tokenStr := r.PostForm.Get("token")
	tokenTypeHint := r.PostForm.Get("token_type_hint")

	if tokenStr == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	clientID, clientSecret, ok := getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}

	clientsMutex.RLock()
	client, exists := clients[clientID]
	clientsMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Unknown client")
		return
	}

	if client.Type == "confidential" {
		if clientSecret == "" {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Client secret is required")
			return
		}
		if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(clientSecret)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Invalid client secret")
			return
		}
	}

	revoked := false

	if tokenTypeHint == "" || tokenTypeHint == "access_token" {
		tokensMutex.Lock()
		if token, exists := tokens[tokenStr]; exists && token.ClientID == clientID {
			token.Revoked = true
			revoked = true
		}
		tokensMutex.Unlock()
	}

	if !revoked && (tokenTypeHint == "" || tokenTypeHint == "refresh_token") {
		refreshTokensMutex.Lock()
		if token, exists := refreshTokens[tokenStr]; exists && token.ClientID == clientID {
			token.Revoked = true
			revoked = true
		}
		refreshTokensMutex.Unlock()
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}

func introspectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}

	r.ParseForm()

	tokenStr := r.PostForm.Get("token")
	tokenTypeHint := r.PostForm.Get("token_type_hint")

	if tokenStr == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	clientID, clientSecret, ok := getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}

	clientsMutex.RLock()
	client, exists := clients[clientID]
	clientsMutex.RUnlock()

	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid_client", "Unknown client")
		return
	}

	if client.Type == "confidential" {
		if clientSecret == "" {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Client secret is required")
			return
		}
		if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(clientSecret)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_client", "Invalid client secret")
			return
		}
	}

	var token *Token
	found := false

	if tokenTypeHint == "" || tokenTypeHint == "access_token" {
		tokensMutex.RLock()
		token, found = tokens[tokenStr]
		tokensMutex.RUnlock()
	}

	if !found && (tokenTypeHint == "" || tokenTypeHint == "refresh_token") {
		refreshTokensMutex.RLock()
		token, found = refreshTokens[tokenStr]
		refreshTokensMutex.RUnlock()
	}

	if !found || token.Revoked || time.Now().After(token.ExpiresAt) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"active": false,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"active":    true,
		"scope":     strings.Join(token.Scopes, " "),
		"client_id": token.ClientID,
		"username":  token.UserID,
		"token_type": token.TokenType,
		"exp":       token.ExpiresAt.Unix(),
		"iat":       token.ExpiresAt.Add(-time.Duration(token.ExpiresIn) * time.Second).Unix(),
		"user_id":   token.UserID,
	})
}

func redirectWithError(w http.ResponseWriter, redirectURI, errCode, errDesc, state string) {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("error", errCode)
	q.Set("error_description", errDesc)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, nil, u.String(), http.StatusFound)
}

func renderAuthorizePage(w http.ResponseWriter, client *Client, redirectURI string, scopes []string, state, codeChallenge, codeChallengeMethod string) {
	tmpl, err := template.New("authorize").Parse(authorizePageTemplate)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "Failed to render page")
		return
	}

	data := map[string]interface{}{
		"ClientID":           client.ID,
		"RedirectURI":        redirectURI,
		"Scopes":             scopes,
		"State":              state,
		"CodeChallenge":      codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
	}

	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	tmpl.Execute(w, data)
}

func renderErrorPage(w http.ResponseWriter, status int, errCode, errDesc string) {
	tmpl, err := template.New("error").Parse(errorPageTemplate)
	if err != nil {
		http.Error(w, errDesc, status)
		return
	}

	data := map[string]interface{}{
		"ErrorCode":   errCode,
		"Description": errDesc,
	}

	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	w.WriteHeader(status)
	tmpl.Execute(w, data)
}

const authorizePageTemplate = `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OAuth2 授权</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .container { background: white; padding: 40px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1); max-width: 480px; width: 90%; }
        h1 { color: #1a73e8; font-size: 24px; margin-bottom: 8px; }
        .subtitle { color: #666; font-size: 14px; margin-bottom: 24px; }
        .client-info { background: #f8f9fa; padding: 16px; border-radius: 8px; margin-bottom: 20px; }
        .client-id { font-family: monospace; font-size: 12px; color: #555; word-break: break-all; }
        .scopes { margin: 20px 0; }
        .scope-item { display: flex; align-items: center; padding: 10px; background: #e8f0fe; margin-bottom: 8px; border-radius: 6px; color: #1a73e8; }
        .scope-item::before { content: "✓"; margin-right: 10px; font-weight: bold; }
        .buttons { display: flex; gap: 12px; margin-top: 24px; }
        button { flex: 1; padding: 12px 24px; border: none; border-radius: 6px; font-size: 14px; font-weight: 500; cursor: pointer; transition: all 0.2s; }
        .approve { background: #1a73e8; color: white; }
        .approve:hover { background: #1557b0; }
        .deny { background: #f1f3f4; color: #333; }
        .deny:hover { background: #e8eaed; }
        .user-input { margin-bottom: 20px; }
        .user-input label { display: block; margin-bottom: 8px; color: #555; font-size: 14px; }
        .user-input input { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 6px; font-size: 14px; }
        .user-input input:focus { outline: none; border-color: #1a73e8; }
    </style>
</head>
<body>
    <div class="container">
        <h1>授权请求</h1>
        <p class="subtitle">应用程序请求访问您的账户</p>
        
        <div class="client-info">
            <div><strong>客户端 ID:</strong></div>
            <div class="client-id">{{.ClientID}}</div>
        </div>

        <div class="scopes">
            <p style="margin-bottom: 12px; color: #555;">请求的权限:</p>
            {{range .Scopes}}
            <div class="scope-item">{{.}}</div>
            {{end}}
        </div>

        <form method="POST" action="/oauth/authorize">
            <input type="hidden" name="response_type" value="code">
            <input type="hidden" name="client_id" value="{{.ClientID}}">
            <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
            <input type="hidden" name="scope" value="{{range .Scopes}}{{.}} {{end}}">
            <input type="hidden" name="state" value="{{.State}}">
            <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
            <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
            
            <div class="user-input">
                <label for="user_id">用户 ID:</label>
                <input type="text" id="user_id" name="user_id" value="test-user" placeholder="输入用户ID">
            </div>

            <div class="buttons">
                <button type="submit" name="decision" value="deny" class="deny">拒绝</button>
                <button type="submit" name="decision" value="approve" class="approve">授权</button>
            </div>
        </form>
    </div>
</body>
</html>
`

const errorPageTemplate = `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OAuth2 错误</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .container { background: white; padding: 40px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.1); max-width: 480px; width: 90%; text-align: center; }
        h1 { color: #d93025; font-size: 24px; margin-bottom: 16px; }
        .error-code { background: #fce8e6; color: #d93025; padding: 8px 16px; border-radius: 6px; display: inline-block; font-family: monospace; margin-bottom: 16px; }
        .description { color: #666; line-height: 1.6; }
    </style>
</head>
<body>
    <div class="container">
        <h1>授权出错</h1>
        <div class="error-code">{{.ErrorCode}}</div>
        <p class="description">{{.Description}}</p>
    </div>
</body>
</html>
`

func cleanupExpiredTokens() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()

		authCodesMutex.Lock()
		for code, authCode := range authCodes {
			if now.After(authCode.ExpiresAt) || authCode.Used {
				delete(authCodes, code)
			}
		}
		authCodesMutex.Unlock()

		tokensMutex.Lock()
		for token, t := range tokens {
			if now.After(t.ExpiresAt) || t.Revoked {
				delete(tokens, token)
			}
		}
		tokensMutex.Unlock()

		refreshTokensMutex.Lock()
		for token, t := range refreshTokens {
			if now.After(t.RefreshExpiresAt) || t.Revoked {
				delete(refreshTokens, token)
			}
		}
		refreshTokensMutex.Unlock()
	}
}

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("/oauth/register", registerClientHandler)
	mux.HandleFunc("/oauth/authorize", authorizeHandler)
	mux.HandleFunc("/oauth/token", tokenHandler)
	mux.HandleFunc("/oauth/revoke", revokeHandler)
	mux.HandleFunc("/oauth/introspect", introspectHandler)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html;charset=UTF-8")
		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head><title>OAuth2 Authorization Server</title></head>
<body style="font-family: sans-serif; max-width: 800px; margin: 50px auto; padding: 20px;">
	<h1>OAuth2 授权服务器</h1>
	<p>标准 OAuth2 授权码流程服务器</p>
	<h2>可用端点:</h2>
	<ul>
		<li><code>POST /oauth/register</code> - 注册客户端</li>
		<li><code>GET/POST /oauth/authorize</code> - 授权端点</li>
		<li><code>POST /oauth/token</code> - 令牌端点</li>
		<li><code>POST /oauth/revoke</code> - 令牌撤销</li>
		<li><code>POST /oauth/introspect</code> - 令牌内省</li>
	</ul>
	<h2>示例:</h2>
	<pre style="background: #f5f5f5; padding: 15px; border-radius: 5px; overflow-x: auto;">
# 1. 注册客户端
curl -X POST http://localhost:8080/oauth/register \
  -H "Content-Type: application/json" \
  -d '{
    "redirect_uris": ["http://localhost:8080/callback"],
    "scopes": ["read", "write"],
    "client_type": "confidential"
  }'

# 2. 打开浏览器进行授权
# http://localhost:8080/oauth/authorize?response_type=code&client_id=YOUR_CLIENT_ID&redirect_uri=http://localhost:8080/callback&scope=read%20write&state=xyz

# 3. 用授权码获取令牌
curl -X POST http://localhost:8080/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "grant_type=authorization_code" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=http://localhost:8080/callback"

# 4. 刷新令牌
curl -X POST http://localhost:8080/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=REFRESH_TOKEN"

# 5. 验证令牌
curl -X POST http://localhost:8080/oauth/introspect \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=ACCESS_TOKEN"

# 6. 撤销令牌
curl -X POST http://localhost:8080/oauth/revoke \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=TOKEN_TO_REVOKE"
	</pre>
</body>
</html>`)
	})

	go cleanupExpiredTokens()

	fmt.Println("OAuth2 Authorization Server starting on :8080")
	fmt.Println("Homepage: http://localhost:8080/")
	if err := http.ListenAndServe(":8080", mux); err != nil {
		fmt.Printf("Server error: %v\n", err)
	}
}
