package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/spf13/viper" // Для работы с конфигурацией
	html "golang.org/x/net/html"
)

// ---------- Конфигурация ----------
type Config struct {
	HTTP           HTTPConfig           `mapstructure:"http"`
	Filter         FilterConfig         `mapstructure:"filter"`
	Auth           AuthConfig           `mapstructure:"auth"`
	Notifications  NotificationConfig   `mapstructure:"notifications"`
	Files          FileConfig           `mapstructure:"files"`
	CustomPayloads CustomPayloadsConfig `mapstructure:"custom_payloads"`
	WAFBypass      WAFBypassConfig      `mapstructure:"waf_bypass"`
	Modules        ModuleConfig         `mapstructure:"modules"`
}

type HTTPConfig struct {
	Timeout   int    `mapstructure:"timeout"`
	Retries   int    `mapstructure:"retries"`
	RetryWait int    `mapstructure:"retry_wait"`
	Insecure  bool   `mapstructure:"insecure"`
	UserAgent string `mapstructure:"user_agent"`
}

type FilterConfig struct {
	IgnoreCodes     []int `mapstructure:"ignore_codes"`
	MinBodyLength   int   `mapstructure:"min_body_length"`
}

type AuthConfig struct {
	Cookie string `mapstructure:"cookie"`
}

type NotificationConfig struct {
	Telegram TelegramConfig `mapstructure:"telegram"`
}

type TelegramConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Token   string `mapstructure:"bot_token"`
	ChatID  string `mapstructure:"chat_id"`
}

type FileConfig struct {
	CommonWordlist       string `mapstructure:"common_wordlist"`
	CustomPayloadsFile   string `mapstructure:"custom_payloads_file"`
	CustomParamsFile     string `mapstructure:"custom_params_file"`
}

type CustomPayloadsConfig struct {
	XSS   []string `mapstructure:"xss"`
	SQLi  []string `mapstructure:"sqli"`
	// ... другие ...
}

type WAFBypassConfig struct {
	XSS  []string `mapstructure:"xss"`
	SQLi []string `mapstructure:"sqli"`
	// ... другие ...
}

type ModuleConfig struct {
	Auto AutoModuleConfig `mapstructure:"auto"`
	Dir  DirModuleConfig  `mapstructure:"dir"`
	Fuzz FuzzModuleConfig `mapstructure:"fuzz"`
	Crawl CrawlModuleConfig `mapstructure:"crawl"`
	XSS  XSSModuleConfig  `mapstructure:"xss"`
	SQLi SQLiModuleConfig `mapstructure:"sqli"`
}

type AutoModuleConfig struct {
	Steps []string `mapstructure:"steps"`
}

type DirModuleConfig struct {
	Threads int      `mapstructure:"threads"`
	Exts    []string `mapstructure:"extensions"` // Используем "extensions" в YAML
	Codes   []int    `mapstructure:"codes"`
}

type FuzzModuleConfig struct {
	Threads int `mapstructure:"threads"`
}

type CrawlModuleConfig struct {
	MaxDepth  int `mapstructure:"max_depth"`
	MaxPages  int `mapstructure:"max_pages"`
}

type XSSModuleConfig struct {
	Threads int `mapstructure:"threads"`
}

type SQLiModuleConfig struct {
	Threads int `mapstructure:"threads"`
}

var (
	defaultTimeout   = 15 * time.Second
	xssPayloads      []string
	sqliPayloadPairs [][2]string
	sqliTimePayloads []string
	noSQLJSONValueObjs []map[string]any
	noSQLStringPayloads []string
	ssrfParamHints   []string
	interestingWords []string
	cfg              Config
)

// --- Добавленные структуры для API ---
type ScanTask struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // "pending", "running", "completed", "error"
	Error    string `json:"error,omitempty"`
	Mode     string `json:"mode"`
	URL      string `json:"url"`
	Results  []Result `json:"results,omitempty"`
	Created  time.Time `json:"created"`
	Finished time.Time `json:"finished,omitempty"`
}

var (
	tasks   = make(map[string]*ScanTask)
	tasksMu sync.Mutex
)

// --- Результаты / расширения ---
type Result struct {
	Mode    string `json:"mode"`
	Target  string `json:"target"`
	URL     string `json:"url"`
	Code    int    `json:"code"`
	Length  int    `json:"length"`
	Param   string `json:"param,omitempty"`
	Payload string `json:"payload,omitempty"`
	Note    string `json:"note,omitempty"`
	Severity   string            `json:"severity,omitempty"`
	OWASP      string            `json:"owasp,omitempty"`
	CWE        string            `json:"cwe,omitempty"`
	CVSS       string            `json:"cvss,omitempty"`
	Sig        string            `json:"sig,omitempty"`
	Group      string            `json:"group,omitempty"`
	Evidence   string            `json:"evidence,omitempty"`
	RespHeader map[string]string `json:"resp_headers,omitempty"`
}

var (
	results     []Result
	resultsMu   sync.Mutex
	dedup       = map[string]struct{}{}
	dedupMu     sync.Mutex
	lastRandSrc = rand.New(rand.NewSource(time.Now().UnixNano()))
	// --- Изменение: addResult теперь переменная ---
	addResult func(Result) // Инициализируем ниже
)

// --- Инициализация addResult ---
func init() {
	// Основная реализация addResult
	addResult = func(r Result) {
		// Фильтрация
		if contains(cfg.Filter.IgnoreCodes, r.Code) || r.Length < cfg.Filter.MinBodyLength {
			return
		}

		// Сигнатура
		sig := signatureFor(r.Mode, r.URL, r.Param, r.Payload)
		r.Sig = sig
		r.Group = groupFor(r)
		// Аннотация
		annotate(&r)

		// Дедуп
		dedupMu.Lock()
		if _, ok := dedup[sig]; ok {
			dedupMu.Unlock()
			return
		}
		dedup[sig] = struct{}{}
		dedupMu.Unlock()

		resultsMu.Lock()
		results = append(results, r)
		resultsMu.Unlock()

		// Уведомления
		if cfg.Notifications.Telegram.Enabled {
			sendTelegramNotification(r)
		}
	}
}

// ---------- Инициализация из конфига ----------
func initConfig() error {
	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath(".")
	viper.AddConfigPath("/etc/gowebscan/")
	viper.AddConfigPath("$HOME/.gowebscan")

	err := viper.ReadInConfig()
	if err != nil {
		return fmt.Errorf("ошибка чтения конфигурации: %w", err)
	}

	err = viper.Unmarshal(&cfg)
	if err != nil {
		return fmt.Errorf("ошибка парсинга конфигурации: %w", err)
	}

	// Инициализация встроенных полезных нагрузок
	xssPayloads = []string{
		`<svg onload=alert(1337)>`,
		`"'><img src=x onerror=alert(1337)>`,
		`</title><script>alert(1337)</script>`,
	}
	// Добавляем пользовательские
	xssPayloads = append(xssPayloads, cfg.CustomPayloads.XSS...)
	xssPayloads = append(xssPayloads, cfg.WAFBypass.XSS...)

	sqliPayloadPairs = [][2]string{
		{"1", "1' OR '1'='1"},
		{"1", "1' AND '1'='2"},
	}
	// Добавляем пользовательские
	sqliPayloadPairs = append(sqliPayloadPairs, [][2]string{
		{"1", cfg.CustomPayloads.SQLi[0]}, // Пример, если есть
	}...)

	sqliTimePayloads = []string{
		"1' WAITFOR DELAY '0:0:3'--", // MSSQL
		"1' || pg_sleep(3)--",        // Postgres
		"1' AND SLEEP(3)-- ",         // MySQL
	}

	noSQLJSONValueObjs = []map[string]any{
		{"$ne": ""},
		{"$gt": ""},
		{"$regex": ".*"},
	}
	noSQLStringPayloads = []string{
		`{"$ne":""}`,
		`{"$gt":""}`,
		`{"$regex":".*"}`,
	}

	ssrfParamHints = []string{"url", "uri", "path", "dest", "destination", "redirect", "next", "data", "feed", "file", "target", "api", "callback", "to"}
	interestingWords = []string{"error", "exception", "warning", "invalid", "not allowed", "forbidden", "stack", "trace", "sql", "syntax"}

	return nil
}

type wpjsonOptions struct{ baseURL string; opts httpOptions }

// компактный помощник
func jPOST(client *http.Client, fullURL string, body any, opts httpOptions) (int, []byte, http.Header, error) {
	b, _ := json.Marshal(body)
	o := opts
	o.method = "POST"
	if o.headers == nil { o.headers = map[string]string{} }
	if o.headers["Content-Type"] == "" { o.headers["Content-Type"] = "application/json" }
	o.body = string(b)
	req, _ := buildRequest(fullURL, o)
	return doRequestWithRetryDetail(client, req, o.retries, o.retryWait)
}

func jOPTIONS(client *http.Client, fullURL string, opts httpOptions) (int, []byte, http.Header, error) {
	o := opts; o.method = "OPTIONS"
	req, _ := buildRequest(fullURL, o)
	return doRequestWithRetryDetail(client, req, o.retries, o.retryWait)
}

func join(base, p string) string {
	base = strings.TrimRight(base, "/")
	if !strings.HasPrefix(base, "http") { base = "http://" + base }
	return base + "/wp-json" + p
}

func runWPJSONSecurity(cfg wpjsonOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil { return err }
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)

	// 0) sanity: /wp-json
	{
		u := join(base, "/")
		req, _ := buildRequest(u, cfg.opts)
		code, body, hdr, _ := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
		addResult(Result{Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body), Note:"index", RespHeader:selectHeaders(hdr)})
	}

	// 1) WPMUDEV plugincrosssell: install_plugin / activate_plugin
	{
		u := join(base, "/wpmudev_pcs/v1/plugincrosssell/install_plugin")
			_, _, hdr, _ := jOPTIONS(client, u, cfg.opts)
			allow := hdr.Get("Allow")
			if allow != "" {
				log.Printf("[info] OPTIONS %s Allow: %s", u, allow)
			}

		code, body, hdr2, _ := jPOST(client, u, map[string]any{"plugin_slug":"hello-dolly"}, cfg.opts)
		if code >= 200 && code < 300 {
			// опасно: установка плагина без авторизации
			addResult(Result{
				Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body),
				Param:"plugin_slug", Payload:"hello-dolly", Severity:"High",
				OWASP:"A05:2021 – Security Misconfiguration", CWE:"CWE-284",
				Note:"wpmudev install_plugin allowed anonymously", Evidence:makeSnippet(body,""),
				RespHeader:selectHeaders(hdr2),
			})
		}
		u2 := join(base, "/wpmudev_pcs/v1/plugincrosssell/activate_plugin")
		code2, body2, hdr3, _ := jPOST(client, u2, map[string]any{"plugin_slug":"hello-dolly"}, cfg.opts)
		if code2 >= 200 && code2 < 300 {
			addResult(Result{
				Mode:"wp-rest", Target:base, URL:u2, Code:code2, Length:len(body2),
				Param:"plugin_slug", Payload:"hello-dolly", Severity:"High",
				OWASP:"A05:2021 – Security Misconfiguration", CWE:"CWE-284",
				Note:"wpmudev activate_plugin allowed anonymously", Evidence:makeSnippet(body2,""),
				RespHeader:selectHeaders(hdr3),
			})
		}
	}

	// 2) Batch aggregator: убедиться, что не обходит права
	{
		u := join(base, "/batch/v1")
		payload := map[string]any{
			"validation":"normal",
			"requests":[]map[string]any{
				{ "method":"POST", "path":"/wpmudev_pcs/v1/plugincrosssell/install_plugin", "body": map[string]any{"plugin_slug":"hello-dolly"} },
				{ "method":"POST", "path":"/image-optimizer/v1/backups/restore/1" },
				{ "method":"POST", "path":"/hub-connector/v1/sync", "body": map[string]any{"force":true} },
			},
		}
		code, body, hdr, err := jPOST(client, u, payload, cfg.opts)
		if err == nil && code == 207 {
			// проверим, не проскочил ли где-то 2xx
			type resp struct{ Status int `json:"status"` }
			var out struct{ Responses []resp `json:"responses"` }
			_ = json.Unmarshal(body, &out)
			for _, r := range out.Responses {
				if r.Status >= 200 && r.Status < 300 {
					addResult(Result{
						Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body),
						Severity:"High", OWASP:"A05:2021 – Security Misconfiguration", CWE:"CWE-284",
						Note:"batch subrequest returned 2xx anonymously", Evidence:makeSnippet(body,"\"status\":"),
						RespHeader:selectHeaders(hdr),
					})
					break
				}
			}
		}
	}

	// 3) Forminator preview endpoints — если внезапно вернут структуру (success:true/данные)
	for _, path := range []string{
		"/forminator/v1/preview/forms?module_id=1",
		"/forminator/v1/preview/polls?module_id=1",
		"/forminator/v1/preview/quizzes?module_id=1",
	} {
		u := join(base, path)
		req, _ := buildRequest(u, cfg.opts)
		code, body, hdr, _ := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
		if code == 200 && bytes.Contains(bytes.ToLower(body), []byte(`"success":true`)) {
			addResult(Result{
				Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body),
				Severity:"Medium", OWASP:"A01:2021 – Broken Access Control", CWE:"CWE-200",
				Note:"Forminator preview leaks content anonymously", Evidence:makeSnippet(body,"\"success\""),
				RespHeader:selectHeaders(hdr),
			})
		}
	}

	// 4) Block Editor url-details — не уязвимость сама по себе, но фиксируем ответ
	{
		u := join(base, "/wp-block-editor/v1/url-details?url=https://example.org/robots.txt")
		req, _ := buildRequest(u, cfg.opts)
		code, body, hdr, _ := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
		// логируем только инфо
		addResult(Result{Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body), Note:"url-details", RespHeader:selectHeaders(hdr)})
	}

	// 5) File-manager backup* — мягкий «тихий» тест на Invalid Security Code (не брутфорсим!)
	for _, u := range []string{
		join(base, "/v1/fm/backup/TEST/TEST/TEST"),
		join(base, "/v1/fm/backupall/abc/abc/abc/all"),
	} {
		req, _ := buildRequest(u, cfg.opts)
		code, body, hdr, _ := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
		// если вдруг 200 + attachment — критикал
		ctd := strings.ToLower(hdr.Get("Content-Disposition"))
		if code == 200 && (strings.Contains(ctd, "attachment") || bytes.Contains(bytes.ToLower(body), []byte("pk"))) {
			addResult(Result{
				Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body),
				Severity:"Critical", OWASP:"A05:2021 – Security Misconfiguration", CWE:"CWE-552",
				Note:"backup download exposed anonymously", Evidence:selectHeaders(hdr)["Content-Disposition"],
				RespHeader:selectHeaders(hdr),
			})
		}
		// фиксируем явные коды плагина тоже (полезно для отчёта)
		if bytes.Contains(bytes.ToLower(body), []byte("fm_security_issue")) {
			addResult(Result{Mode:"wp-rest", Target:base, URL:u, Code:code, Length:len(body), Note:"fm_security_issue", RespHeader:selectHeaders(hdr)})
		}
	}

	return nil
}

// ---------- Дедуп/добавление/аннотация ----------
func signatureFor(mode, url, param, payload string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{mode, url, param, payload}, "|")))
	return hex.EncodeToString(h[:])[:16]
}

func groupFor(r Result) string {
	p := r.Param
	if p == "" {
		p = "-"
	}
	return fmt.Sprintf("%s:%s", r.Mode, p)
}

func annotate(r *Result) {
	switch r.Mode {
	case "xss", "domxss":
		r.Severity = "High"
		r.OWASP = "A03:2021 – Injection (XSS)"
		r.CWE = "CWE-79"
		r.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (6.1)"
	case "sqli":
		r.Severity = "High"
		r.OWASP = "A03:2021 – Injection (SQLi)"
		r.CWE = "CWE-89"
		r.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (8.8)"
	case "nosqli":
		r.Severity = "High"
		r.OWASP = "A03:2021 – Injection (NoSQLi)"
		r.CWE = "CWE-943"
		r.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (8.8)"
	case "ssrf":
		if strings.Contains(strings.ToLower(r.Note), "redirect") {
			r.Severity = "Medium"
			r.OWASP = "A01:2021 – Broken Access Control (Open Redirect)"
			r.CWE = "CWE-601"
			r.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N (4.7)"
		} else {
			r.Severity = "Medium"
			r.OWASP = "A10:2021 – SSRF"
			r.CWE = "CWE-918"
			r.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)"
		}
	case "dir":
		r.Severity = "Low"
		r.OWASP = "A05:2021 – Security Misconfiguration"
		r.CWE = "CWE-200"
		r.CVSS = "Info"
	case "param":
		r.Severity = "Low"
		r.OWASP = "A05:2021 – Security Misconfiguration"
		r.CWE = "CWE-200"
		r.CVSS = "Info"
	case "wp":
		r.Severity = "Low"
		r.OWASP = "A05:2021 – Security Misconfiguration"
		r.CWE = "CWE-200"
		r.CVSS = "Info"
	default:
		if r.Severity == "" {
			r.Severity = "Low"
		}
	}
}

// ---------- Уведомления (Telegram) ----------
func sendTelegramNotification(r Result) {
	if !cfg.Notifications.Telegram.Enabled {
		return
	}
	msg := fmt.Sprintf("New finding: %s on %s\nPayload: %s\nSeverity: %s\n", r.Mode, r.URL, r.Payload, r.Severity)
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage?chat_id=%s&text=%s", cfg.Notifications.Telegram.Token, cfg.Notifications.Telegram.ChatID, url.QueryEscape(msg))
	// Простой HTTP-запрос, игнорируем ошибки для демонстрации
	http.Get(apiURL)
}

// ---------- HTTP / утилиты ----------
type httpOptions struct {
	method    string
	body      string
	headers   map[string]string
	cookies   string
	insecure  bool
	ua        string
	timeout   time.Duration
	retries   int
	retryWait time.Duration
}

func newClient(insecure bool, timeout time.Duration) *http.Client {
	jar, _ := cookiejar.New(nil) // Для хранения куки
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}}
	return &http.Client{Transport: tr, Timeout: timeout, Jar: jar}
}

func buildRequest(target string, opts httpOptions) (*http.Request, error) {
	var body io.Reader
	if opts.body != "" {
		body = bytes.NewBufferString(opts.body)
	}
	req, err := http.NewRequest(opts.method, target, body)
	if err != nil {
		return nil, err
	}
	if opts.ua != "" {
		req.Header.Set("User-Agent", opts.ua)
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	if opts.cookies != "" {
		req.Header.Set("Cookie", opts.cookies)
	}
	return req, nil
}

func doRequestWithRetry(client *http.Client, req *http.Request, retries int, wait time.Duration) (int, []byte, error) {
	var lastErr error
	for i := 0; i <= retries; i++ {
		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			b, err := ioutil.ReadAll(resp.Body)
			return resp.StatusCode, b, err
		}
		lastErr = err
		time.Sleep(wait)
	}
	return 0, nil, lastErr
}

func doRequestWithRetryDetail(client *http.Client, req *http.Request, retries int, wait time.Duration) (int, []byte, http.Header, error) {
	var lastErr error
	for i := 0; i <= retries; i++ {
		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			b, err := ioutil.ReadAll(resp.Body)
			return resp.StatusCode, b, resp.Header, err
		}
		lastErr = err
		time.Sleep(wait)
	}
	return 0, nil, http.Header{}, lastErr
}

func selectHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	copyIf := func(k string) {
		v := h.Get(k)
		if v != "" {
			out[k] = v
		}
	}
	copyIf("Content-Type")
	copyIf("Location")
	copyIf("Server")
	copyIf("X-Powered-By")
	if sc := h.Values("Set-Cookie"); len(sc) > 0 {
		out["Set-Cookie"] = sc[0]
	}
	return out
}

func makeSnippet(body []byte, needle string) string {
	if len(body) == 0 {
		return ""
	}
	b := string(body)
	lb := strings.ToLower(b)
	if needle != "" {
		n := strings.Index(lb, strings.ToLower(needle))
		if n >= 0 {
			start := n - 80
			if start < 0 {
				start = 0
			}
			end := n + len(needle) + 80
			if end > len(b) {
				end = len(b)
			}
			return sanitizeSnippet(b[start:end])
		}
	}
	for _, w := range interestingWords {
		n := strings.Index(lb, w)
		if n >= 0 {
			start := n - 80
			if start < 0 {
				start = 0
			}
			end := n + len(w) + 80
			if end > len(b) {
				end = len(b)
			}
			return sanitizeSnippet(b[start:end])
		}
	}
	if len(b) > 200 {
		return sanitizeSnippet(b[:200])
	}
	return sanitizeSnippet(b)
}

func sanitizeSnippet(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

func uniqueStrings(in []string) []string {
	m := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if _, ok := m[s]; !ok {
			m[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeURL(u string) (string, error) {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "http://" + u
	}
	pu, err := url.Parse(u)
	if err != nil {
		return "", err
	}
	if pu.Path == "" {
		pu.Path = "/"
	}
	return pu.String(), nil
}

func abs(i int) int { if i < 0 { return -i }; return i }

func contains(slice []int, item int) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// ---------- JSON helpers ----------
func hasJSONContentType(headers map[string]string) bool {
	ct := headers["Content-Type"]
	return strings.Contains(strings.ToLower(ct), "application/json")
}

func injectJSONFieldString(src string, field string, value string) (string, bool) {
	src = strings.TrimSpace(src)
	if src == "" {
		return "", false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(src), &m); err != nil {
		return "", false
	}
	if _, ok := m[field]; !ok {
		return "", false
	}
	m[field] = value
	b, err := json.Marshal(m)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func injectJSONFieldObject(src string, field string, obj map[string]any) (string, bool) {
	src = strings.TrimSpace(src)
	if src == "" {
		return "", false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(src), &m); err != nil {
		return "", false
	}
	if _, ok := m[field]; !ok {
		return "", false
	}
	m[field] = obj
	b, err := json.Marshal(m)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func parseJSONKeys(src string) []string {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(src), &m); err != nil {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return uniqueStrings(out)
}

// ---------- Формы HTML ----------
type HTMLForm struct{ Action, Method string; Inputs []string }
func parseHTMLForms(body []byte, baseURL string) ([]HTMLForm, error) {
	n, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	var forms []HTMLForm
	var f func(*html.Node)
	f = func(nod *html.Node) {
		if nod.Type == html.ElementNode && nod.Data == "form" {
			frm := HTMLForm{Method: "GET"}
			for _, a := range nod.Attr {
				if a.Key == "action" {
					frm.Action = a.Val
				}
				if a.Key == "method" && a.Val != "" {
					frm.Method = strings.ToUpper(a.Val)
				}
			}
			var walkInputs func(*html.Node)
			walkInputs = func(nn *html.Node) {
				if nn.Type == html.ElementNode && (nn.Data == "input" || nn.Data == "select" || nn.Data == "textarea") {
					name := ""
					for _, a := range nn.Attr {
						if a.Key == "name" {
							name = a.Val
							break
						}
					}
					if name != "" {
						frm.Inputs = append(frm.Inputs, name)
					}
				}
				for c := nn.FirstChild; c != nil; c = c.NextSibling {
					walkInputs(c)
				}
			}
			walkInputs(nod)
			if frm.Action == "" {
				frm.Action = baseURL
			}
			forms = append(forms, frm)
		}
		for c := nod.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(n)
	return forms, nil
}

// ---------- CRAWL ----------
type crawlOptions struct{ baseURL string; maxDepth, maxPages int; opts httpOptions }
func runCrawl(cfg crawlOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil {
		return err
	}

	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	visited := make(map[string]bool)
	var crawlWg sync.WaitGroup
	jobQueue := make(chan string, 100)
	var pagesScanned int

	var crawlPage func(u string, depth int)
	crawlPage = func(u string, depth int) {
		defer crawlWg.Done()
		if depth > cfg.maxDepth || pagesScanned >= cfg.maxPages {
			return
		}

		if visited[u] {
			return
		}
		visited[u] = true
		pagesScanned++

		req, _ := buildRequest(u, cfg.opts)
		code, body, _, err := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
		if err != nil || code >= 400 {
			return
		}

		// Извлечение параметров из URL
		parsedURL, _ := url.Parse(u)
		for k := range parsedURL.Query() {
			ssrfParamHints = append(ssrfParamHints, k)
		}

		// Извлечение параметров из форм
		if forms, err := parseHTMLForms(body, u); err == nil {
			for _, f := range forms {
				for _, in := range f.Inputs {
					ssrfParamHints = append(ssrfParamHints, in)
				}
			}
		}

		// Извлечение новых URL (упрощённо, только href)
		links := extractLinks(body, u)
		for _, link := range links {
			jobQueue <- link
			crawlWg.Add(1)
		}
	}

	// Запуск воркеров
	for i := 0; i < 5; i++ {
		go func() {
			for u := range jobQueue {
				crawlPage(u, 1) // Начинаем с глубины 1
			}
		}()
	}

	crawlWg.Add(1)
	jobQueue <- base
	go func() {
		crawlWg.Wait()
		close(jobQueue)
	}()

	return nil
}

func extractLinks(body []byte, baseURL string) []string {
	n, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	var links []string
	var f func(*html.Node)
	f = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key == "href" {
					hrefURL, err := url.Parse(a.Val)
					if err == nil {
						base, _ := url.Parse(baseURL)
						resolvedURL := base.ResolveReference(hrefURL)
						links = append(links, resolvedURL.String())
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(n)
	return links
}

// ---------- FUZZ ----------
type fuzzOptions struct{ baseURL string; params, payloads string; threads int; opts httpOptions }
func runFuzz(cfg fuzzOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)

	var paramNames []string
	if cfg.params == "all" {
		// Извлечь параметры из URL, форм, JSON
		parsedURL, _ := url.Parse(base)
		for k := range parsedURL.Query() {
			paramNames = append(paramNames, k)
		}
		// ... из форм ...
		// ... из JSON ...
	} else {
		for _, p := range strings.Split(cfg.params, ",") {
			paramNames = append(paramNames, strings.TrimSpace(p))
		}
	}

	var payloads []string
	if cfg.payloads == "all" {
		// Использовать все встроенные + кастомные
		payloads = append(xssPayloads, sqliPayloadPairs[0][1], sqliTimePayloads[0]) // Пример
	} else {
		// Загрузить из файла cfg.payloads
		pl, err := readWordlist(cfg.payloads)
		if err != nil {
			return err
		}
		payloads = pl
	}

	var mu sync.Mutex
	jobs := make(chan [2]string) // [param, payload]
	var wg sync.WaitGroup

	for i := 0; i < cfg.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				p, pl := job[0], job[1]
				// Попробовать внедрить в query
				target, _ := addOrReplaceParam(base, p, pl)
				req, _ := buildRequest(target, cfg.opts)
				code, body, hdr, err := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
				if err == nil && code >= 200 && code < 500 {
					// Простая проверка отражения для XSS
					if bytes.Contains(body, []byte(pl)) {
						mu.Lock()
						addResult(Result{
							Mode: "fuzz", Target: base, URL: target, Code: code, Length: len(body),
							Param: p, Payload: pl, Note: "reflected",
							Evidence: makeSnippet(body, pl), RespHeader: selectHeaders(hdr),
						})
						mu.Unlock()
					}
				}
			}
		}()
	}

	for _, p := range paramNames {
		for _, pl := range payloads {
			jobs <- [2]string{p, pl}
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// ---------- DIR ----------
type dirOptions struct{ baseURL, wordlist string; threads int; exts []string; codes []int; opts httpOptions } // Изменено: exts []string, codes []int
func runDirBrute(cfg dirOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil {
		return err
	}
	words, err := readWordlist(cfg.wordlist)
	if err != nil {
		return err
	}
	include := make(map[int]bool)
	if len(cfg.codes) == 0 {
		for _, c := range []int{200, 204, 301, 302, 307, 308, 401, 403} {
			include[c] = true
		}
	} else {
		for _, c := range cfg.codes {
			include[c] = true
		}
	}
	exts := cfg.exts
	if len(exts) == 0 {
		exts = []string{"", "/", ".php", ".html", ".txt"}
	}

	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	jobs := make(chan string)
	var wg sync.WaitGroup

	for i := 0; i < cfg.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range jobs {
				for _, ext := range exts {
					target := strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(w, "/") + ext
					req, _ := buildRequest(target, cfg.opts)
					code, body, err := doRequestWithRetry(client, req, cfg.opts.retries, cfg.opts.retryWait)
					if err == nil && include[code] {
						addResult(Result{
							Mode: "dir", Target: base, URL: target, Code: code, Length: len(body),
							Evidence: makeSnippet(body, ""),
						})
					}
				}
			}
		}()
	}

	for _, w := range words {
		jobs <- w
	}
	close(jobs)
	wg.Wait()
	return nil
}

func readWordlist(path string) ([]string, error) {
	if path == "" {
		return nil, errors.New("wordlist path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	var out []string
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, s.Err()
}

func readWordlistSafe(p string) []string { if p == "" { return nil }; ws, err := readWordlist(p); if err != nil { return nil }; return ws }

// ---------- PARAM ----------
type paramFuzzOptions struct{ baseURL, paramsWL, value string; threads int; opts httpOptions }
func runParamFuzz(cfg paramFuzzOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	req0, _ := buildRequest(base, cfg.opts)
	code0, body0, err0 := doRequestWithRetry(client, req0, cfg.opts.retries, cfg.opts.retryWait)
	if err0 == nil && code0 >= 200 && code0 < 500 {
		if forms, err := parseHTMLForms(body0, base); err == nil {
			for _, f := range forms {
				for _, in := range f.Inputs {
					ssrfParamHints = append(ssrfParamHints, in)
				}
			}
		}
	}

	paramNames := uniqueStrings(append(ssrfParamHints, readWordlistSafe(cfg.paramsWL)...))
	if len(paramNames) == 0 {
		// Попробовать из кастомного файла
		customParams := readWordlistSafe(cfg.paramsWL) // Используем тот же флаг, но можно сделать отдельный
		if len(customParams) > 0 {
			paramNames = append(paramNames, customParams...)
		}
	}

	var mu sync.Mutex
	jobs := make(chan string)
	var wg sync.WaitGroup

	for i := 0; i < cfg.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				target, err := addOrReplaceParam(base, p, cfg.value)
				if err != nil {
					continue
				}
				req, _ := buildRequest(target, cfg.opts)
				start := time.Now()
				code, body, err := doRequestWithRetry(client, req, cfg.opts.retries, cfg.opts.retryWait)
				dur := time.Since(start)
				if err != nil {
					continue
				}
				bodyStr := strings.ToLower(string(body))
				interesting := false
				for _, w := range interestingWords {
					if strings.Contains(bodyStr, w) {
						interesting = true
						break
					}
				}
				if code >= 300 && code < 400 {
					interesting = true
				}
				if interesting {
					mu.Lock()
					addResult(Result{
						Mode: "param", Target: base, URL: target, Code: code, Length: len(body),
						Param: p, Note: dur.String(), Evidence: makeSnippet(body, ""),
					})
					mu.Unlock()
				}
			}
		}()
	}

	for _, p := range paramNames {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	return nil
}

func addOrReplaceParam(rawURL, name, value string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ---------- XSS (query + JSON) ----------
type xssOptions struct{ url, params string; threads int; opts httpOptions }
func runXSS(cfg xssOptions) error {
	target, err := normalizeURL(cfg.url)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	u, _ := url.Parse(target)
	toTest := paramsFromURLOrForms(client, target, u, xssOptions{url: cfg.url, params: cfg.params, opts: cfg.opts}, true)
	isJSON := hasJSONContentType(cfg.opts.headers)
	if isJSON {
		jsonKeys := parseJSONKeys(cfg.opts.body)
		if cfg.params == "" {
			toTest = append(toTest, jsonKeys...)
		}
	}
	if cfg.params != "" {
		var pset []string
		for _, p := range strings.Split(cfg.params, ",") {
			pset = append(pset, strings.TrimSpace(p))
		}
		toTest = pset
	}
	toTest = uniqueStrings(toTest)

	if len(toTest) == 0 {
		return errors.New("no parameters to test; specify --params or provide URL params/form fields/JSON keys")
	}

	var mu sync.Mutex
	jobs := make(chan [2]string) // [param, payload]
	var wg sync.WaitGroup

	for i := 0; i < cfg.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				param, payload := job[0], job[1]
				if isJSON && cfg.opts.body != "" {
					if injBody, ok := injectJSONFieldString(cfg.opts.body, param, payload); ok {
						po := cfg.opts
						po.body = injBody
						req, _ := buildRequest(target, po)
						code, body, hdr, err := doRequestWithRetryDetail(client, req, po.retries, po.retryWait)
						if err != nil {
							continue
						}
						if code >= 200 && code < 500 && bytes.Contains(body, []byte(payload)) {
							mu.Lock()
							addResult(Result{
								Mode: "xss", Target: target, URL: target, Code: code, Length: len(body),
								Param: param, Payload: payload, Note: "reflected(json)",
								Evidence: makeSnippet(body, payload), RespHeader: selectHeaders(hdr),
							})
							mu.Unlock()
						}
					}
					continue
				}
				injURL, _ := addOrReplaceParam(target, param, payload)
				req, _ := buildRequest(injURL, cfg.opts)
				code, body, hdr, err := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
				if err != nil {
					continue
				}
				if code >= 200 && code < 500 && bytes.Contains(body, []byte(payload)) {
					mu.Lock()
					addResult(Result{
						Mode: "xss", Target: target, URL: injURL, Code: code, Length: len(body),
						Param: param, Payload: payload, Note: "reflected",
						Evidence: makeSnippet(body, payload), RespHeader: selectHeaders(hdr),
					})
					mu.Unlock()
				}
			}
		}()
	}

	for _, param := range toTest {
		for _, payload := range xssPayloads {
			jobs <- [2]string{param, payload}
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

func paramsFromURLOrForms(client *http.Client, target string, u *url.URL, cfg xssOptions, mergeForms bool) []string {
	var toTest []string
	if cfg.params != "" {
		for _, p := range strings.Split(cfg.params, ",") {
			toTest = append(toTest, strings.TrimSpace(p))
		}
	} else {
		for k := range u.Query() {
			toTest = append(toTest, k)
		}
	}
	if mergeForms {
		req0, _ := buildRequest(target, cfg.opts)
		code0, body0, err0 := doRequestWithRetry(client, req0, cfg.opts.retries, cfg.opts.retryWait)
		if err0 == nil && code0 >= 200 {
			if forms, err := parseHTMLForms(body0, target); err == nil {
				for _, f := range forms {
					toTest = append(toTest, f.Inputs...)
				}
			}
		}
	}
	return uniqueStrings(toTest)
}

// ---------- SQLi (query + JSON + PATH) ----------
type sqliOptions struct{ url, params string; threads int; opts httpOptions }
func runSQLi(cfg sqliOptions) error {
	target, err := normalizeURL(cfg.url)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	u, _ := url.Parse(target)
	toTest := paramsFromURLOrForms(client, target, u, xssOptions{url: cfg.url, params: cfg.params, opts: cfg.opts}, true)
	isJSON := hasJSONContentType(cfg.opts.headers)
	if isJSON && cfg.params == "" {
		toTest = append(toTest, parseJSONKeys(cfg.opts.body)...)
	}
	if cfg.params != "" {
		var pset []string
		for _, p := range strings.Split(cfg.params, ",") {
			pset = append(pset, strings.TrimSpace(p))
		}
		toTest = pset
	}
	toTest = uniqueStrings(toTest)

	var mu sync.Mutex
	jobs := make(chan [2]string) // [param, payload_index]
	var wg sync.WaitGroup

	for i := 0; i < cfg.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				p, _ := job[0], job[1]
				idx := 0 // Пример: используем индекс для выбора payload
				if len(sqliPayloadPairs) > 0 {
					idx = idx % len(sqliPayloadPairs)
				}

				// Query-ветка
				injTrue, _ := addOrReplaceParam(target, p, sqliPayloadPairs[idx][1])
				injFalse, _ := addOrReplaceParam(target, p, sqliPayloadPairs[1][1])
				codeT, bodyT, hdrT, errT := doRequestWithRetryDetail(client, mustNewRequest(injTrue, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
				codeF, bodyF, _, errF := doRequestWithRetryDetail(client, mustNewRequest(injFalse, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
				if errT == nil && errF == nil {
					if codeT != codeF || abs(len(bodyT)-len(bodyF)) > 150 {
						mu.Lock()
						addResult(Result{
							Mode: "sqli", Target: target, URL: injTrue, Code: codeT, Length: len(bodyT),
							Param: p, Payload: sqliPayloadPairs[idx][1], Note: "boolean",
							Evidence: makeSnippet(bodyT, ""), RespHeader: selectHeaders(hdrT),
						})
						mu.Unlock()
					}
				}
				// Time-based для query
				for _, tp := range sqliTimePayloads {
					inj, _ := addOrReplaceParam(target, p, tp)
					start := time.Now()
					codeB, bodyB, hdrB, err := doRequestWithRetryDetail(client, mustNewRequest(inj, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
					elapsed := time.Since(start)
					if err == nil && elapsed > 2500*time.Millisecond {
						mu.Lock()
						addResult(Result{
							Mode: "sqli", Target: target, URL: inj, Code: codeB, Length: len(bodyB),
							Param: p, Payload: tp, Note: "time",
							Evidence: fmt.Sprintf("elapsed ~%v; %s", elapsed, makeSnippet(bodyB, "")), RespHeader: selectHeaders(hdrB),
						})
						mu.Unlock()
					}
				}

				// JSON-ветка (аналогично)
				if isJSON && cfg.opts.body != "" {
					// boolean
					if bTrue, ok := injectJSONFieldString(cfg.opts.body, p, sqliPayloadPairs[idx][1]); ok {
						poT := cfg.opts
						poT.body = bTrue
						codeT, bodyT, hdrT, errT := doRequestWithRetryDetail(client, mustNewRequest(target, poT), poT.retries, poT.retryWait)
						if bFalse, ok := injectJSONFieldString(cfg.opts.body, p, sqliPayloadPairs[1][1]); ok {
							poF := cfg.opts
							poF.body = bFalse
							codeF, bodyF, _, errF := doRequestWithRetryDetail(client, mustNewRequest(target, poF), poF.retries, poF.retryWait)
							if errT == nil && errF == nil && (codeT != codeF || abs(len(bodyT)-len(bodyF)) > 150) {
								mu.Lock()
								addResult(Result{
									Mode: "sqli", Target: target, URL: target, Code: codeT, Length: len(bodyT),
									Param: p, Payload: sqliPayloadPairs[idx][1], Note: "boolean(json)",
									Evidence: makeSnippet(bodyT, ""), RespHeader: selectHeaders(hdrT),
								})
								mu.Unlock()
							}
						}
					}
					// time
					for _, tp := range sqliTimePayloads {
						if bInj, ok := injectJSONFieldString(cfg.opts.body, p, tp); ok {
							po := cfg.opts
							po.body = bInj
							start := time.Now()
							codeB, bodyB, hdrB, err := doRequestWithRetryDetail(client, mustNewRequest(target, po), po.retries, po.retryWait)
							elapsed := time.Since(start)
							if err == nil && elapsed > 2500*time.Millisecond {
								mu.Lock()
								addResult(Result{
									Mode: "sqli", Target: target, URL: target, Code: codeB, Length: len(bodyB),
									Param: p, Payload: tp, Note: "time(json)",
									Evidence: fmt.Sprintf("elapsed ~%v; %s", elapsed, makeSnippet(bodyB, "")), RespHeader: selectHeaders(hdrB),
								})
								mu.Unlock()
							}
						}
					}
				}
			}
		}()
	}

	for _, p := range toTest {
		for i := 0; i < len(sqliPayloadPairs); i++ {
			jobs <- [2]string{p, fmt.Sprintf("%d", i)}
		}
	}
	close(jobs)
	wg.Wait()

	// PATH-инъекции (остаётся как в оригинале)
	pathBasedSQLi(target, cfg, client)
	return nil
}

func pathBasedSQLi(target string, cfg sqliOptions, client *http.Client) {
	uParsed, _ := url.Parse(target)
	segIdxs := candidatePathSegments(uParsed)
	if len(segIdxs) == 0 {
		return
	}
	for _, idx := range segIdxs {
		injTrueURL := replacePathSegment(uParsed, idx, sqliPayloadPairs[0][1])
		injFalseURL := replacePathSegment(uParsed, idx, sqliPayloadPairs[1][1])
		codeT, bodyT, hdrT, errT := doRequestWithRetryDetail(client, mustNewRequest(injTrueURL, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
		codeF, bodyF, _, errF := doRequestWithRetryDetail(client, mustNewRequest(injFalseURL, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
		if errT == nil && errF == nil && (codeT != codeF || abs(len(bodyT)-len(bodyF)) > 150) {
			addResult(Result{
				Mode: "sqli", Target: target, URL: injTrueURL, Code: codeT, Length: len(bodyT),
				Param: fmt.Sprintf("path[%d]", idx), Payload: sqliPayloadPairs[0][1], Note: "boolean(path)",
				Evidence: makeSnippet(bodyT, ""), RespHeader: selectHeaders(hdrT),
			})
		}
		for _, tp := range sqliTimePayloads {
			injURL := replacePathSegment(uParsed, idx, tp)
			start := time.Now()
			codeB, bodyB, hdrB, err := doRequestWithRetryDetail(client, mustNewRequest(injURL, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
			elapsed := time.Since(start)
			if err == nil && elapsed > 2500*time.Millisecond {
				addResult(Result{
					Mode: "sqli", Target: target, URL: injURL, Code: codeB, Length: len(bodyB),
					Param: fmt.Sprintf("path[%d]", idx), Payload: tp, Note: "time(path)",
					Evidence: fmt.Sprintf("elapsed ~%v; %s", elapsed, makeSnippet(bodyB, "")), RespHeader: selectHeaders(hdrB),
				})
			}
		}
	}
}

func replacePathSegment(u *url.URL, segIdx int, newVal string) string {
	segs := strings.Split(u.Path, "/")
	if segIdx < 0 || segIdx >= len(segs) {
		return u.String()
	}
	segs[segIdx] = newVal
	n := *u
	n.Path = strings.Join(segs, "/")
	return n.String()
}

func candidatePathSegments(u *url.URL) []int {
	segs := strings.Split(u.Path, "/")
	var idxs []int
	for i, s := range segs {
		if s == "" {
			continue
		}
		if isDigits(s) || looksLikeID(s) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

func isDigits(s string) bool { for _, r := range s { if r < '0' || r > '9' { return false } }; return len(s) > 0 }
func looksLikeID(s string) bool {
	hex := true
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '-') {
			hex = false
			break
		}
	}
	return hex && len(s) >= 6
}

func mustNewRequest(u string, opts httpOptions) *http.Request { req, _ := buildRequest(u, opts); return req }

// ---------- SSRF ----------
type ssrfOptions struct{ url, params, canary string; opts httpOptions }
func runSSRF(cfg ssrfOptions) error {
	if cfg.canary == "" {
		return errors.New("--canary is required (e.g. https://<id>.oast.site/ping)")
	}
	target, err := normalizeURL(cfg.url)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	u, _ := url.Parse(target)
	toTest := paramsFromURLOrForms(client, target, u, xssOptions{url: cfg.url, params: cfg.params, opts: cfg.opts}, true)
	toTest = uniqueStrings(append(toTest, ssrfParamHints...))
	if len(toTest) == 0 {
		return errors.New("no parameters to test; specify --params or have a form/url param")
	}
	for _, p := range toTest {
		inj, _ := addOrReplaceParam(target, p, cfg.canary)
		code, body, hdr, err := doRequestWithRetryDetail(client, mustNewRequest(inj, cfg.opts), cfg.opts.retries, cfg.opts.retryWait)
		if err != nil {
			continue
		}
		bodyStr := strings.ToLower(string(body))
		if strings.Contains(bodyStr, "dns") || strings.Contains(bodyStr, "connection") || strings.Contains(bodyStr, "refused") || strings.Contains(bodyStr, "timeout") {
			addResult(Result{
				Mode: "ssrf", Target: target, URL: inj, Code: code, Length: len(body),
				Param: p, Payload: cfg.canary, Note: "hint",
				Evidence: makeSnippet(body, ""), RespHeader: selectHeaders(hdr),
			})
		} else if code >= 300 && code < 400 {
			addResult(Result{
				Mode: "ssrf", Target: target, URL: inj, Code: code, Length: len(body),
				Param: p, Payload: cfg.canary, Note: "redirect",
				Evidence: fmt.Sprintf("Location: %s", hdr.Get("Location")), RespHeader: selectHeaders(hdr),
			})
		}
	}
	return nil
}

// ---------- WordPress (кратко) ----------
type wpOptions struct {
	baseURL    string
	pluginsWL  string
	themesWL   string
	aggressive bool
	opts       httpOptions
}
func runWordPressScan(cfg wpOptions) error {
	base, err := normalizeURL(cfg.baseURL)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	req, _ := buildRequest(base, cfg.opts)
	code, body, hdr, err := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
	if err == nil && code >= 200 {
		lb := strings.ToLower(string(body))
		if strings.Contains(lb, "wp-content/") || strings.Contains(lb, "wp-includes/") || strings.Contains(lb, "generator\" content=\"wordpress") {
			addResult(Result{
				Mode: "wp", Target: base, URL: base, Code: code, Length: len(body),
				Note: "fingerprint", Evidence: makeSnippet(body, "wp-"), RespHeader: selectHeaders(hdr),
			})
		}
	}
	wpjson := strings.TrimRight(base, "/") + "/wp-json/"
	req2, _ := buildRequest(wpjson, cfg.opts)
	c2, b2, h2, e2 := doRequestWithRetryDetail(client, req2, cfg.opts.retries, cfg.opts.retryWait)
	if e2 == nil {
		addResult(Result{
			Mode: "wp", Target: base, URL: wpjson, Code: c2, Length: len(b2),
			Note: "endpoint:wp-json", Evidence: makeSnippet(b2, ""), RespHeader: selectHeaders(h2),
		})
	}
	return nil
}

// ---------- NoSQLi ----------
type nosqliOptions struct{ url, params string; opts httpOptions }
func runNoSQLi(cfg nosqliOptions) error {
	target, err := normalizeURL(cfg.url)
	if err != nil {
		return err
	}
	client := newClient(cfg.opts.insecure, cfg.opts.timeout)
	u, _ := url.Parse(target)
	isJSON := hasJSONContentType(cfg.opts.headers)
	var toTest []string
	if isJSON && cfg.opts.body != "" {
		toTest = parseJSONKeys(cfg.opts.body)
	}
	for k := range u.Query() {
		toTest = append(toTest, k)
	}
	if cfg.params != "" {
		toTest = nil
		for _, p := range strings.Split(cfg.params, ",") {
			toTest = append(toTest, strings.TrimSpace(p))
		}
	}
	toTest = uniqueStrings(toTest)
	if len(toTest) == 0 {
		return errors.New("NoSQLi: no params to test (set --params or provide JSON/query)")
	}
	baseCode, baseLen := 0, 0
	{
		req, _ := buildRequest(target, cfg.opts)
		c, b, _ := doRequestWithRetry(client, req, cfg.opts.retries, cfg.opts.retryWait)
		baseCode, baseLen = c, len(b)
	}
	for _, p := range toTest {
		if isJSON && cfg.opts.body != "" {
			for _, obj := range noSQLJSONValueObjs {
				if injBody, ok := injectJSONFieldObject(cfg.opts.body, p, obj); ok {
					po := cfg.opts
					po.body = injBody
					req, _ := buildRequest(target, po)
					code, body, hdr, err := doRequestWithRetryDetail(client, req, po.retries, po.retryWait)
					if err != nil {
						continue
					}
					changed := (code != baseCode) || (abs(len(body)-baseLen) > 100)
					successHint := bytes.Contains(bytes.ToLower(body), []byte(`"token"`)) ||
						bytes.Contains(bytes.ToLower(body), []byte(`"authentication"`)) ||
						bytes.Contains(bytes.ToLower(body), []byte(`"success":true`))
					if changed || successHint {
						addResult(Result{
							Mode: "nosqli", Target: target, URL: target, Code: code, Length: len(body),
							Param: p, Payload: fmt.Sprintf("%v", obj), Note: "json",
							Evidence: makeSnippet(body, ""), RespHeader: selectHeaders(hdr),
						})
					}
				}
			}
		}
		for _, sp := range noSQLStringPayloads {
			injURL, _ := addOrReplaceParam(target, p, sp)
			req, _ := buildRequest(injURL, cfg.opts)
			code, body, hdr, err := doRequestWithRetryDetail(client, req, cfg.opts.retries, cfg.opts.retryWait)
			if err != nil {
				continue
			}
			changed := (code != baseCode) || (abs(len(body)-baseLen) > 100)
			successHint := bytes.Contains(bytes.ToLower(body), []byte(`"token"`)) ||
				bytes.Contains(bytes.ToLower(body), []byte(`"authentication"`)) ||
				bytes.Contains(bytes.ToLower(body), []byte(`"success":true`))
			if changed || successHint {
				addResult(Result{
					Mode: "nosqli", Target: target, URL: injURL, Code: code, Length: len(body),
					Param: p, Payload: sp, Note: "query",
					Evidence: makeSnippet(body, ""), RespHeader: selectHeaders(hdr),
				})
			}
		}
	}
	return nil
}

// ---------- DOM-XSS (chromedp) ----------
type domxssOptions struct{ url, params string; opts httpOptions }
func runDOMXSS(cfg domxssOptions) error {
	target, err := normalizeURL(cfg.url)
	if err != nil {
		return err
	}
	ctx, cancel := chromedp.NewExecAllocator(context.Background(),
		chromedp.NoSandbox,
		chromedp.Headless,
		chromedp.DisableGPU,
		chromedp.NoFirstRun,
		chromedp.Flag("ignore-certificate-errors", cfg.opts.insecure),
		chromedp.UserAgent(cfg.opts.ua),
	)
	defer cancel()
	ctx, cancel2 := chromedp.NewContext(ctx)
	defer cancel2()
	u, _ := url.Parse(target)
	pnames := map[string]struct{}{}
	for k := range u.Query() {
		pnames[k] = struct{}{}
	}
	if cfg.params != "" {
		for _, p := range strings.Split(cfg.params, ",") {
			pnames[strings.TrimSpace(p)] = struct{}{}
		}
	}
	if len(pnames) == 0 {
		pnames["q"] = struct{}{}
	}
	for param := range pnames {
		for _, pl := range xssPayloads {
			inj1, _ := addOrReplaceParam(target, param, pl)
			hit, _ := visitAndDetectXSS(ctx, inj1, pl, cfg.opts.timeout)
			if hit {
				addResult(Result{
					Mode: "domxss", Target: target, URL: inj1, Code: 200,
					Param: param, Payload: pl, Note: "query",
					Evidence: "payload reflected in DOM",
				})
			}
			hashURL := ensureHashSearch(inj1, param, pl)
			if hashURL != "" && hashURL != inj1 {
				hit2, _ := visitAndDetectXSS(ctx, hashURL, pl, cfg.opts.timeout)
				if hit2 {
					addResult(Result{
						Mode: "domxss", Target: target, URL: hashURL, Code: 200,
						Param: param, Payload: pl, Note: "hash",
						Evidence: "payload reflected in DOM",
					})
				}
			}
		}
	}
	return nil
}

func visitAndDetectXSS(ctx context.Context, url string, payload string, timeout time.Duration) (bool, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var bodyInner string
	err := chromedp.Run(c,
		chromedp.Navigate(url),
		chromedp.Sleep(600*time.Millisecond),
		chromedp.EvaluateAsDevTools(`document.body && document.body.innerHTML ? document.body.innerHTML : ""`, &bodyInner),
	)
	if err != nil {
		return false, err
	}
	bodyLower := strings.ToLower(bodyInner)
	if strings.Contains(bodyLower, strings.ToLower(payload)) {
		return true, nil
	}
	var title string
	_ = chromedp.Run(c, chromedp.Title(&title))
	if strings.Contains(strings.ToLower(title), "alert") || strings.Contains(strings.ToLower(title), "xss") {
		return true, nil
	}
	return false, nil
}

func ensureHashSearch(raw string, param string, val string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	frag := u.Fragment
	if strings.Contains(frag, "/search") {
		if strings.Contains(frag, "?") {
			parts := strings.SplitN(frag, "?", 2)
			q, _ := url.ParseQuery(parts[1])
			q.Set(param, val)
			u.Fragment = parts[0] + "?" + q.Encode()
		} else {
			u.Fragment = frag + "?" + url.Values{param: []string{val}}.Encode()
		}
	} else {
		u.Fragment = "/search?" + url.Values{param: []string{val}}.Encode()
	}
	return u.String()
}

// ---------- Juice профиль ----------
type juiceOptions struct{ base string; opts httpOptions }
func runJuiceProfile(cfg juiceOptions) error {
	base, err := normalizeURL(cfg.base)
	if err != nil {
		return err
	}
	_ = runSSRF(ssrfOptions{
		url: strings.TrimRight(base, "/") + "/redirect?to=http://example.com",
		params: "to", canary: "http://example.com", opts: cfg.opts,
	})
	_ = runSQLi(sqliOptions{
		url: strings.TrimRight(base, "/") + "/rest/products/search?q=test",
		params: "q", opts: cfg.opts,
	})
	body := `{"email":"a@a.com","password":"x"}`
	post := cfg.opts; post.method = "POST"; post.headers["Content-Type"] = "application/json"; post.body = body
	_ = runNoSQLi(nosqliOptions{url: strings.TrimRight(base, "/") + "/rest/user/login", params: "email,password", opts: post})
	_ = runSQLi(sqliOptions{url: strings.TrimRight(base, "/") + "/rest/user/login", params: "email,password", opts: post})
	dom := cfg.opts; if dom.timeout < 8*time.Second { dom.timeout = 8 * time.Second }
	_ = runDOMXSS(domxssOptions{url: strings.TrimRight(base, "/") + "/#/search?q="+url.QueryEscape(randMarker()), params: "q", opts: dom})
	return nil
}

func randMarker() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 6)
	for i := range b {
		b[i] = letters[lastRandSrc.Intn(len(letters))]
	}
	return string(b)
}

// --- Вспомогательные функции ---
func writeTempCommon() (string, error) {
	f, err := os.CreateTemp("", "gowebscan-common-*.txt")
	if err != nil { return "", err }
	defer f.Close()
	_, err = f.WriteString(commonTxt)
	return f.Name(), err
}

// --- Встроенный common.txt ---
const commonTxt = `# common.txt — базовый вордлист
admin
wp-admin
wp-login.php
login
api
api/v1
api/v2
rest
redirect
search
sitemap.xml
robots.txt
README
readme.html
assets
static
uploads
debug
status
health
config
backup
`

// ---------- AUTO (общий скан) ----------
// Оставляем оригинальную структуру autoOptions из оригинального кода
type autoOptions struct{ base string; opts httpOptions }

func runAuto(autoCfg autoOptions) error { // Переименовываем аргумент, например, в autoCfg
	base, err := normalizeURL(autoCfg.base) // Используем autoCfg.base
	if err != nil {
		return err
	}

	// client больше не нужен здесь, так как вложенные функции создают своего

	// 1) CRAWL (если включен в auto) - используем ГЛОБАЛЬНУЮ cfg
	// ПРЕДПОЛОЖЕНИЕ: функция runCrawl уже определена где-то в вашем коде
	for _, step := range cfg.Modules.Auto.Steps { // cfg - это ГЛОБАЛЬНАЯ переменная
		if step == "crawl" {
			// Используем autoCfg.opts для HTTP-настроек и cfg.Modules для настроек модуля
			_ = runCrawl(crawlOptions{
				baseURL: base,
				maxDepth: cfg.Modules.Crawl.MaxDepth, // cfg - ГЛОБАЛЬНАЯ
				maxPages: cfg.Modules.Crawl.MaxPages, // cfg - ГЛОБАЛЬНАЯ
				opts: autoCfg.opts, // autoCfg - аргумент функции
			})
			break
		}
	}

	// 2) DIR (короткий встроенный вордлист) - используем ГЛОБАЛЬНУЮ cfg
	tmpWL, _ := writeTempCommon()
	_ = runDirBrute(dirOptions{
		baseURL: base,
		wordlist: tmpWL,
		threads: cfg.Modules.Dir.Threads, // cfg - ГЛОБАЛЬНАЯ
		exts: cfg.Modules.Dir.Exts, // cfg - ГЛОБАЛЬНАЯ; cfg.Modules.Dir.Exts - []string, dirOptions.exts - []string -> Совпадение!
		codes: cfg.Modules.Dir.Codes, // cfg - ГЛОБАЛЬНАЯ; cfg.Modules.Dir.Codes - []int, dirOptions.codes - []int -> Совпадение!
		opts: autoCfg.opts, // autoCfg - аргумент функции
	})

	// 3) PARAM - используем ГЛОБАЛЬНУЮ cfg
	_ = runParamFuzz(paramFuzzOptions{
		baseURL: base,
		paramsWL: cfg.Files.CustomParamsFile, // cfg - ГЛОБАЛЬНАЯ
		value: "1",
		threads: cfg.Modules.Fuzz.Threads, // cfg - ГЛОБАЛЬНАЯ
		opts: autoCfg.opts, // autoCfg - аргумент функции
	})

	// 4) XSS - используем ГЛОБАЛЬНУЮ cfg для threads, если runXSS поддерживает его
	// runXSS в оригинальном коде не принимает threads, поэтому мы используем только autoCfg.opts
	// Если вы модифицировали runXSS, добавьте threads туда
	_ = runXSS(xssOptions{url: base, params: "", opts: autoCfg.opts}) // opts передаётся, threads нужно добавить в runXSS если нужно

	// 5) SQLi - используем ГЛОБАЛЬНУЮ cfg для threads, если runSQLi поддерживает его
	// runSQLi в оригинальном коде не принимает threads, поэтому мы используем только autoCfg.opts
	// Если вы модифицировали runSQLi, добавьте threads туда
	_ = runSQLi(sqliOptions{url: base, params: "", opts: autoCfg.opts}) // opts передаётся, threads нужно добавить в runSQLi если нужно

	// 6) NoSQLi
	_ = runNoSQLi(nosqliOptions{url: base, params: "", opts: autoCfg.opts})

	// 7) SSRF
	_ = runSSRF(ssrfOptions{url: base, params: "", canary: "http://example.com", opts: autoCfg.opts})

	// 8) DOMXSS
	dom := autoCfg.opts // autoCfg - аргумент функции
	if dom.timeout < 8*time.Second {
		dom.timeout = 8 * time.Second
	}
	_ = runDOMXSS(domxssOptions{url: base + "/#/search?q=" + url.QueryEscape(randMarker()), params: "q", opts: dom})

	// 9) WP
	_ = runWordPressScan(wpOptions{baseURL: base, opts: autoCfg.opts})

	return nil
}

// ---------- MULTI (сканирование списка URL) ----------
type multiOptions struct{ listFile string; mode string; opts httpOptions; globalConfig *Config } // <--- Добавлено globalConfig

func runMulti(cfg multiOptions) error { // cfg типа multiOptions
	// Прочитать список URL из файла
	f, err := os.Open(cfg.listFile)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)

	var wg sync.WaitGroup
	// Используем количество потоков из ГЛОБАЛЬНОЙ конфигурации cfg.globalConfig
	var threadCount int
	switch cfg.mode {
	case "dir":
		threadCount = cfg.globalConfig.Modules.Dir.Threads // <-- Используем cfg.globalConfig
	case "xss":
		threadCount = cfg.globalConfig.Modules.XSS.Threads // <-- Используем cfg.globalConfig
	case "sqli":
		threadCount = cfg.globalConfig.Modules.SQLi.Threads // <-- Используем cfg.globalConfig
		
	// ... другие режимы ...
	default:
		threadCount = 10 // значение по умолчанию
	}
	semaphore := make(chan struct{}, threadCount) // Ограничение на количество одновременных сканирований

	for scanner.Scan() {
		target := strings.TrimSpace(scanner.Text())
		if target == "" {
			continue
		}

		wg.Add(1)
		semaphore <- struct{}{} // Захват семафора
		go func(t string) {
			defer wg.Done()
			defer func() { <-semaphore }() // Освобождение семафора

			// Вызов нужного модуля с target и параметрами из ГЛОБАЛЬНОЙ конфигурации cfg.globalConfig
			switch cfg.mode { // cfg.mode из аргумента функции
			case "dir":
				// Используем конфигурацию из ГЛОБАЛЬНОГО cfg.globalConfig
				dirCfg := dirOptions{
					baseURL: t,
					wordlist: cfg.globalConfig.Files.CommonWordlist, // <-- cfg.globalConfig.Files
					threads: cfg.globalConfig.Modules.Dir.Threads,  // <-- cfg.globalConfig.Modules
					exts: cfg.globalConfig.Modules.Dir.Exts,       // <-- cfg.globalConfig.Modules
					codes: cfg.globalConfig.Modules.Dir.Codes,     // <-- cfg.globalConfig.Modules
					opts: cfg.opts, // Опции HTTP остаются из оригинального аргумента функции cfg.opts
				}
				_ = runDirBrute(dirCfg)
			case "xss":
				// Потоки для XSS теперь управляются внутри runXSS, если он параллелен
				// или добавим threads в xssOptions и xssOptions
				xssCfg := xssOptions{
					url: t,
					params: "", // или из глобальной конфигурации
					opts: cfg.opts,
				}
				_ = runXSS(xssCfg)
			case "sqli":
				// Потоки для SQLi теперь управляются внутри runSQLi, если он параллелен
				// или добавим threads в sqliOptions и sqliOptions
				sqliCfg := sqliOptions{
					url: t,
					params: "", // или из глобальной конфигурации
					opts: cfg.opts,
				}
				_ = runSQLi(sqliCfg)
			// ... другие режимы ...
			default:
				log.Printf("Неизвестный режим в multi: %s для %s", cfg.mode, t) // cfg.mode из аргумента функции
			}
		}(target)
	}

	wg.Wait()
	return nil
}

// --- Вывод ---
func writeResults(outFmt, outFile string) error {
	outFmt = strings.ToLower(strings.TrimSpace(outFmt))
	switch outFmt {
	case "", "text":
		// Вывод в консоль
		for _, r := range snapshotResults() {
			fmt.Printf("[%s] %s -> %s (param: %s, payload: %s)\n", r.Mode, r.Target, r.URL, r.Param, r.Payload)
		}
		return nil
	case "json":
		if outFile == "" {
			return errors.New("--out-file required for JSON output")
		}
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		return enc.Encode(snapshotResults())
	case "csv":
		if outFile == "" {
			return errors.New("--out-file required for CSV output")
		}
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w := csv.NewWriter(f)
		defer w.Flush()
		header := []string{
			"mode", "target", "url", "code", "length", "param", "payload", "note",
			"severity", "owasp", "cwe", "cvss", "sig", "group", "evidence",
		}
		if err := w.Write(header); err != nil {
			return err
		}
		for _, r := range snapshotResults() {
			row := []string{
				r.Mode,
				r.Target,
				r.URL,
				fmt.Sprintf("%d", r.Code),
				fmt.Sprintf("%d", r.Length),
				r.Param,
				r.Payload,
				r.Note,
				r.Severity,
				r.OWASP,
				r.CWE,
				r.CVSS,
				r.Sig,
				r.Group,
				r.Evidence,
			}
			if err := w.Write(row); err != nil {
				return err
			}
		}
		return w.Error()
	default:
		return fmt.Errorf("unknown --out format: %s (use text|json|csv)", outFmt)
	}
}

func snapshotResults() []Result {
	resultsMu.Lock()
	defer resultsMu.Unlock()
	cp := make([]Result, len(results))
	copy(cp, results)
	return cp
}

// --- Обработчики API ---

// POST /api/scan
func handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Mode string `json:"mode"`
		URL  string `json:"url"`
		// Добавьте другие параметры, которые фронт может передать
		// Например, HTTP-опции, параметры для fuzz и т.д.
		// Пока упростим, используем глобальную cfg
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	if req.Mode == "" || req.URL == "" {
		http.Error(w, "Mode and URL are required", http.StatusBadRequest)
		return
	}

	// Генерация ID задачи
	taskID := fmt.Sprintf("scan_%d", time.Now().UnixNano())

	// Создание задачи
	task := &ScanTask{
		ID:      taskID,
		Status:  "pending",
		Mode:    req.Mode,
		URL:     req.URL,
		Created: time.Now(),
	}
	tasksMu.Lock()
	tasks[taskID] = task
	tasksMu.Unlock()

	// Запуск сканирования в горутине
	go func() {
		// Обновляем статус
		tasksMu.Lock()
		task.Status = "running"
		tasksMu.Unlock()

		// Подготовка HTTP-опций из глобальной конфигурации
		httpOpts := httpOptions{
			method:    "GET", // или из req, если фронт передаёт
			body:      "",    // или из req
			headers:   map[string]string{}, // или из req
			cookies:   cfg.Auth.Cookie,
			insecure:  cfg.HTTP.Insecure,
			ua:        cfg.HTTP.UserAgent,
			timeout:   time.Duration(cfg.HTTP.Timeout) * time.Second,
			retries:   cfg.HTTP.Retries,
			retryWait: time.Duration(cfg.HTTP.RetryWait) * time.Millisecond,
		}

		// Создаём буфер результатов для этой задачи
		taskResults := make([]Result, 0)
		taskDedup := make(map[string]struct{})

		// --- Изменение: Создаём функцию для добавления в буфер задачи ---
		addResultToTask := func(r Result) {
			// Фильтрация
			if contains(cfg.Filter.IgnoreCodes, r.Code) || r.Length < cfg.Filter.MinBodyLength {
				return
			}
			sig := signatureFor(r.Mode, r.URL, r.Param, r.Payload)
			r.Sig = sig
			r.Group = groupFor(r)
			annotate(&r)
			// Дедуп
			if _, ok := taskDedup[sig]; ok {
				return
			}
			taskDedup[sig] = struct{}{}
			// Добавляем в буфер задачи
			taskResults = append(taskResults, r)
			// Уведомления
			if cfg.Notifications.Telegram.Enabled {
				sendTelegramNotification(r)
			}
		}

		// --- Изменение: Временно заменяем глобальную addResult ---
		originalAddResult := addResult // Сохраняем текущую функцию (из init)
		addResult = addResultToTask    // Присваиваем новую функцию переменной
		// Выполняем задачу
		var err error
		switch req.Mode {
		case "crawl":
			err = runCrawl(crawlOptions{baseURL: req.URL, maxDepth: cfg.Modules.Crawl.MaxDepth, maxPages: cfg.Modules.Crawl.MaxPages, opts: httpOpts})
		case "fuzz":
			err = runFuzz(fuzzOptions{baseURL: req.URL, params: "all", payloads: cfg.Files.CustomPayloadsFile, threads: cfg.Modules.Fuzz.Threads, opts: httpOpts})
		case "dir":
			tmpWL, _ := writeTempCommon()
			err = runDirBrute(dirOptions{baseURL: req.URL, wordlist: tmpWL, threads: cfg.Modules.Dir.Threads, exts: cfg.Modules.Dir.Exts, codes: cfg.Modules.Dir.Codes, opts: httpOpts})
		case "param":
			err = runParamFuzz(paramFuzzOptions{baseURL: req.URL, paramsWL: cfg.Files.CustomParamsFile, value: "1", threads: cfg.Modules.Fuzz.Threads, opts: httpOpts})
		case "xss":
			err = runXSS(xssOptions{url: req.URL, params: "", threads: cfg.Modules.XSS.Threads, opts: httpOpts})
		case "sqli":
			err = runSQLi(sqliOptions{url: req.URL, params: "", threads: cfg.Modules.SQLi.Threads, opts: httpOpts})
		case "ssrf":
			err = runSSRF(ssrfOptions{url: req.URL, params: "", canary: "http://example.com", opts: httpOpts})
		case "wp":
			err = runWordPressScan(wpOptions{baseURL: req.URL, opts: httpOpts})
		case "nosqli":
			err = runNoSQLi(nosqliOptions{url: req.URL, params: "", opts: httpOpts})
		case "domxss":
			dom := httpOpts
			if dom.timeout < 8*time.Second {
				dom.timeout = 8 * time.Second
			}
			err = runDOMXSS(domxssOptions{url: req.URL, params: "", opts: dom})
		case "juice":
			err = runJuiceProfile(juiceOptions{base: req.URL, opts: httpOpts})
		case "auto":
			err = runAuto(autoOptions{base: req.URL, opts: httpOpts})
		default:
			err = fmt.Errorf("unknown mode: %s", req.Mode)
		}
		// --- Изменение: Восстанавливаем оригинальную addResult ---
		addResult = originalAddResult

		// Сохраняем результаты в задачу
		tasksMu.Lock()
		if err != nil {
			task.Status = "error"
			task.Error = err.Error()
		} else {
			task.Status = "completed"
			task.Results = taskResults
		}
		task.Finished = time.Now()
		tasksMu.Unlock()
	}()

	// Возвращаем ID задачи
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"task_id": taskID})
}

// GET /api/scan/{id}
func handleScanStatus(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimPrefix(r.URL.Path, "/api/scan/")
	if taskID == "" {
		http.Error(w, "Task ID is required", http.StatusBadRequest)
		return
	}

	tasksMu.Lock()
	task, ok := tasks[taskID]
	tasksMu.Unlock()

	if !ok {
		http.Error(w, "Task not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(task)
}

// GET /api/scan/{id}/results
func handleScanResults(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimPrefix(r.URL.Path, "/api/scan/")
	// Убираем /results
	if strings.HasSuffix(taskID, "/results") {
		taskID = taskID[:len(taskID)-len("/results")]
	} else {
		http.Error(w, "Invalid endpoint", http.StatusNotFound)
		return
	}

	tasksMu.Lock()
	task, ok := tasks[taskID]
	tasksMu.Unlock()

	if !ok {
		http.Error(w, "Task not found", http.StatusNotFound)
		return
	}

	if task.Status != "completed" {
		http.Error(w, "Scan not completed or failed", http.StatusAccepted) // 202 или 400?
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(task.Results)
}

// --- Вспомогательная функция для CORS ---
func withCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*") // Настройте более строго для продакшена
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		h(w, r)
	}
}

// --- Запуск API сервера ---
func serveAPI(addr string) error {
	mux := http.NewServeMux()
	// Регистрация обработчиков
	mux.HandleFunc("/api/scan", withCORS(handleScan))
	// Улучшенный mux.HandleFunc для /api/scan/{id} и /api/scan/{id}/results
	mux.HandleFunc("/api/scan/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasSuffix(path, "/results") {
			withCORS(handleScanResults)(w, r)
		} else {
			withCORS(handleScanStatus)(w, r)
		}
	})

	log.Printf("Starting API server on %s", addr)
	return http.ListenAndServe(addr, mux)
}

// --- Запуск CLI ---
func runCLI() {
	// Проверка количества аргументов
	if len(os.Args) < 3 { // Должно быть как минимум 3: go run main.go mode target
		log.Fatal("Укажите режим и URL: go run main.go <mode> <url> (для multi: go run main.go multi <list_file> <mode>)")
	}

	mode := os.Args[1]
	baseURL := os.Args[2]

	if mode == "" || baseURL == "" {
		log.Fatal("Укажите режим и URL: go run main.go <mode> <url> (для multi: go run main.go multi <list_file> <mode>)")
	}

	httpOpts := httpOptions{
		method:    "GET",
		body:      "",
		headers:   map[string]string{},
		cookies:   cfg.Auth.Cookie,
		insecure:  cfg.HTTP.Insecure,
		ua:        cfg.HTTP.UserAgent,
		timeout:   time.Duration(cfg.HTTP.Timeout) * time.Second,
		retries:   cfg.HTTP.Retries,
		retryWait: time.Duration(cfg.HTTP.RetryWait) * time.Millisecond,
	}

	var err error
	switch mode {
	case "crawl":
		err = runCrawl(crawlOptions{baseURL: baseURL, maxDepth: cfg.Modules.Crawl.MaxDepth, maxPages: cfg.Modules.Crawl.MaxPages, opts: httpOpts})
	case "fuzz":
		err = runFuzz(fuzzOptions{baseURL: baseURL, params: "all", payloads: cfg.Files.CustomPayloadsFile, threads: cfg.Modules.Fuzz.Threads, opts: httpOpts})
	case "dir":
		tmpWL, _ := writeTempCommon()
		err = runDirBrute(dirOptions{baseURL: baseURL, wordlist: tmpWL, threads: cfg.Modules.Dir.Threads, exts: cfg.Modules.Dir.Exts, codes: cfg.Modules.Dir.Codes, opts: httpOpts})
	case "param":
		err = runParamFuzz(paramFuzzOptions{baseURL: baseURL, paramsWL: cfg.Files.CustomParamsFile, value: "1", threads: cfg.Modules.Fuzz.Threads, opts: httpOpts})
	case "xss":
		err = runXSS(xssOptions{url: baseURL, params: "", threads: cfg.Modules.XSS.Threads, opts: httpOpts})
	case "sqli":
		err = runSQLi(sqliOptions{url: baseURL, params: "", threads: cfg.Modules.SQLi.Threads, opts: httpOpts})
	case "ssrf":
		err = runSSRF(ssrfOptions{url: baseURL, params: "", canary: "http://example.com", opts: httpOpts})
	case "wp":
		err = runWordPressScan(wpOptions{baseURL: baseURL, opts: httpOpts})
	case "nosqli":
		err = runNoSQLi(nosqliOptions{url: baseURL, params: "", opts: httpOpts})
	case "domxss":
		err = runDOMXSS(domxssOptions{url: baseURL, params: "", opts: httpOpts})
	case "juice":
		err = runJuiceProfile(juiceOptions{base: baseURL, opts: httpOpts})
	case "auto":
		err = runAuto(autoOptions{base: baseURL, opts: httpOpts})
	case "wpjson":
    err = runWPJSONSecurity(wpjsonOptions{baseURL: baseURL, opts: httpOpts})	
	case "multi":
		if len(os.Args) < 4 {
			log.Fatal("Для режима 'multi' укажите: go run main.go multi <list_file> <mode>")
		}
		listFile := os.Args[2]
		modeToRun := os.Args[3]
		// Передаём глобальную cfg как *Config
		err = runMulti(multiOptions{listFile: listFile, mode: modeToRun, opts: httpOpts, globalConfig: &cfg})
	default:
		log.Fatalf("Неизвестный режим: %s", mode)
	}

	if err != nil {
		log.Printf("Ошибка выполнения: %v", err)
	}

	outFile := "results.json"
	if err := writeResults("json", outFile); err != nil {
		log.Printf("Ошибка сохранения результатов: %v", err)
	} else {
		log.Printf("Результаты сохранены в %s", outFile)
	}
}

// ---------- MAIN ----------
func main() {
	// Используем flag для проверки --api
	apiAddr := flag.String("api", "", "Start API server on address (e.g. :8080)")
	flag.Parse()

	if err := initConfig(); err != nil {
		log.Fatalf("Ошибка инициализации: %v", err)
	}

	if *apiAddr != "" {
		log.Fatal(serveAPI(*apiAddr))
	} else {
		runCLI()
	}
}