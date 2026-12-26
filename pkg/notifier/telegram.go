package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lap-dog/pkg/config"
	"lap-dog/pkg/event"
	"lap-dog/pkg/storage"
	"lap-dog/pkg/updater"
)

type TelegramNotifier struct {
	cfg        *config.Config
	store      *storage.Storage
	httpClient *http.Client
	baseURL    string
	startTime  time.Time
	version    string
}

func NewTelegramNotifier(cfg *config.Config, store *storage.Storage) *TelegramNotifier {
	return &TelegramNotifier{
		cfg:        cfg,
		store:      store,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		baseURL:    "https://api.telegram.org",
		startTime:  time.Now(),
		version:    "dev",
	}
}

// SetVersion sets the agent version string for update checks
func (t *TelegramNotifier) SetVersion(v string) {
	t.version = v
}

// SetBaseURL allows overriding the Telegram API endpoint (useful for testing)
func (t *TelegramNotifier) SetBaseURL(u string) {
	t.baseURL = strings.TrimRight(u, "/")
}

func (t *TelegramNotifier) SendMessage(chatID int64, text string) error {
	if t.cfg.TelegramBotToken == "" {
		return fmt.Errorf("telegram_bot_token is not configured")
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", t.baseURL, t.cfg.TelegramBotToken)

	payload := map[string]interface{}{
		"chat_id":    chatID,
		"text":       text,
		"parse_mode": "HTML",
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := t.httpClient.Post(endpoint, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	return nil
}

// SendPhoto uploads a photo with an HTML caption via Telegram's sendPhoto API
func (t *TelegramNotifier) SendPhoto(chatID int64, photoPath string, caption string) error {
	if t.cfg.TelegramBotToken == "" {
		return fmt.Errorf("telegram_bot_token is not configured")
	}

	file, err := os.Open(photoPath)
	if err != nil {
		return fmt.Errorf("failed to open photo file: %w", err)
	}
	defer file.Close()

	var b bytes.Buffer
	w := multipart.NewWriter(&b)

	if err := w.WriteField("chat_id", strconv.FormatInt(chatID, 10)); err != nil {
		return err
	}

	if caption != "" {
		// Telegram photo caption maximum length is 1024 characters
		if len(caption) > 1024 {
			caption = caption[:1020] + "..."
		}
		if err := w.WriteField("caption", caption); err != nil {
			return err
		}
		if err := w.WriteField("parse_mode", "HTML"); err != nil {
			return err
		}
	}

	part, err := w.CreateFormFile("photo", filepath.Base(photoPath))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, file); err != nil {
		return err
	}

	if err := w.Close(); err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendPhoto", t.baseURL, t.cfg.TelegramBotToken)
	req, err := http.NewRequest("POST", endpoint, &b)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	return nil
}

func connectorEventType(evtType event.EventType) string {
	switch evtType {
	case event.LoginFailure:
		return "workstation.login_failed"
	case event.LoginSuccess:
		return "workstation.login_success"
	case event.Unlock:
		return "workstation.unlock"
	case event.RemoteLogin:
		return "workstation.remote_login"
	case event.USBInsert:
		return "workstation.usb_insert"
	case event.Heartbeat:
		return "workstation.heartbeat"
	default:
		return "workstation." + strings.ToLower(string(evtType))
	}
}

// forwardToConnector sends the event through device-signed POST to the
// connector. The connector is the single authoritative Telegram channel.
func (t *TelegramNotifier) forwardToConnector(evt event.SecurityEvent) error {
	if strings.TrimSpace(t.cfg.ConnectorURL) == "" {
		return fmt.Errorf("connector_url not configured")
	}
	devicesPath := strings.TrimSpace(t.cfg.ConnectorDevicesPath)
	if devicesPath == "" {
		return fmt.Errorf("connector_devices_path not configured")
	}
	rawDevices, err := os.ReadFile(devicesPath)
	if err != nil {
		return fmt.Errorf("read mesh devices: %w", err)
	}
	var devices map[string]string
	if err := json.Unmarshal(rawDevices, &devices); err != nil {
		return fmt.Errorf("parse mesh devices: %w", err)
	}
	deviceID := "workstation"
	secret := devices[deviceID]
	if secret == "" {
		return fmt.Errorf("no device secret for %s", deviceID)
	}
	payload := map[string]interface{}{
		"username":  evt.Username,
		"source_ip": evt.SourceIP,
		"details":   evt.Details,
		"hostname":  evt.Hostname,
		"device_id": evt.DeviceID,
	}
	if evt.ImagePath != "" {
		if img, err := os.ReadFile(evt.ImagePath); err == nil && len(img) > 0 {
			payload["jpeg_b64"] = base64.StdEncoding.EncodeToString(img)
		}
	}
	envelope := map[string]interface{}{
		"schema_version": 1,
		"event_id":       "lapdog-" + evt.ID,
		"event_type":     connectorEventType(evt.EventType),
		"source_device":  deviceID,
		"timestamp":      float64(evt.Timestamp.UnixNano()) / 1e9,
		"severity":       strings.ToLower(string(evt.Severity)),
		"payload":        payload,
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	ts := time.Now().Unix()
	sum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%s\n%d\n%x", deviceID, ts, sum)
	req, err := http.NewRequest("POST", strings.TrimRight(t.cfg.ConnectorURL, "/")+"/api/events/ingest", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Device-Id", deviceID)
	req.Header.Set("X-Device-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Device-Signature", fmt.Sprintf("%x", mac.Sum(nil)))
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("connector ingest error (status %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// StartQueueDispatcher runs the offline-first retry loop to send queued alerts
func (t *TelegramNotifier) StartQueueDispatcher(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	backoff := 1 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if t.store.QueueSize() == 0 {
				backoff = 1 * time.Second
				continue
			}

			evt, err := t.store.Dequeue()
			if err != nil || evt == nil {
				continue
			}

			// When a connector is configured, forward through the authoritative
			// Telegram channel so the connector aggregates evidence.
			if strings.TrimSpace(t.cfg.ConnectorURL) != "" {
				if fwdErr := t.forwardToConnector(*evt); fwdErr == nil {
					log.Printf("[Notifier] Event %s forwarded to connector", evt.EventType)
					_ = t.store.RecordSent(*evt)
					if evt.ImagePath != "" {
						_ = os.Remove(evt.ImagePath)
					}
					backoff = 1 * time.Second
					continue
				} else {
					log.Printf("[Notifier] Connector forward failed (will retry, no duplicate Telegram send): %v", fwdErr)
					_ = t.store.Enqueue(*evt)
					time.Sleep(backoff)
					backoff *= 2
					if backoff > 30*time.Second {
						backoff = 30 * time.Second
					}
					continue
				}
			}

			if t.cfg.TelegramBotToken == "" || t.cfg.TelegramChatID == 0 {
				log.Printf("[Notifier] Telegram not configured; skipping alert dispatch for %s", evt.EventType)
				_ = t.store.RecordSent(*evt)
				continue
			}

			msg := evt.FormatTelegramHTML()
			var dispatchErr error

			// Check if event has a webcam snapshot attached
			if evt.ImagePath != "" {
				if _, statErr := os.Stat(evt.ImagePath); statErr == nil {
					dispatchErr = t.SendPhoto(t.cfg.TelegramChatID, evt.ImagePath, msg)
					if dispatchErr != nil {
						log.Printf("[Notifier] SendPhoto failed: %v. Attempting SendMessage fallback...", dispatchErr)
						// Fallback to text message so alert is never lost if image transmission fails
						dispatchErr = t.SendMessage(t.cfg.TelegramChatID, msg)
					}
					if dispatchErr == nil {
						// Clean up temporary photo once successfully delivered
						_ = os.Remove(evt.ImagePath)
					}
				} else {
					log.Printf("[Notifier] Snapshot %s no longer on disk; falling back to text alert", evt.ImagePath)
					dispatchErr = t.SendMessage(t.cfg.TelegramChatID, msg)
				}
			} else {
				dispatchErr = t.SendMessage(t.cfg.TelegramChatID, msg)
			}

			if dispatchErr != nil {
				log.Printf("[Notifier] Failed to dispatch Telegram alert (will re-enqueue): %v", dispatchErr)
				_ = t.store.Enqueue(*evt) // Re-enqueue for retry

				// Exponential backoff up to 30s
				time.Sleep(backoff)
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			} else {
				log.Printf("[Notifier] Alert dispatched successfully to Telegram chat %d", t.cfg.TelegramChatID)
				_ = t.store.RecordSent(*evt)
				backoff = 1 * time.Second
			}
		}
	}
}

type TelegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		MessageID int64 `json:"message_id"`
		From      struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
		} `json:"from"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		Text string `json:"text"`
	} `json:"message"`
}

type TelegramGetUpdatesResp struct {
	OK     bool             `json:"ok"`
	Result []TelegramUpdate `json:"result"`
}

// StartCommandPoller polls Telegram getUpdates for interactive bot commands
func (t *TelegramNotifier) StartCommandPoller(ctx context.Context) {
	if t.cfg.TelegramBotToken == "" {
		log.Printf("[Notifier] Telegram token missing; command poller disabled")
		return
	}

	var lastUpdateID int64 = 0

	ticker := time.NewTicker(t.cfg.PollInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			updates, err := t.getUpdates(lastUpdateID + 1)
			if err != nil {
				continue
			}

			for _, upd := range updates {
				if upd.UpdateID > lastUpdateID {
					lastUpdateID = upd.UpdateID
				}
				if upd.Message != nil {
					t.handleCommand(upd.Message.Chat.ID, upd.Message.Text)
				}
			}
		}
	}
}

func (t *TelegramNotifier) getUpdates(offset int64) ([]TelegramUpdate, error) {
	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?offset=%d&timeout=0", t.baseURL, t.cfg.TelegramBotToken, offset)
	resp, err := t.httpClient.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var uResp TelegramGetUpdatesResp
	if err := json.NewDecoder(resp.Body).Decode(&uResp); err != nil {
		return nil, err
	}

	return uResp.Result, nil
}

func (t *TelegramNotifier) handleCommand(chatID int64, text string) {
	cmd := strings.TrimSpace(strings.Split(text, "@")[0])
	cmd = strings.ToLower(cmd)

	switch cmd {
	case "/away":
		_ = t.store.SetAwayMode(true)
		t.cfg.AwayMode = true
		reply := "🔒 <b>Away Mode ARMED</b>\n\nlap-dog is actively watching for authentication & access events. Alerts will fire immediately on suspicious activity."
		_ = t.SendMessage(chatID, reply)

	case "/back":
		_ = t.store.SetAwayMode(false)
		t.cfg.AwayMode = false
		reply := "🟢 <b>Away Mode DISARMED</b>\n\nWelcome back! Non-critical alerts are now suppressed while you are at your laptop."
		_ = t.SendMessage(chatID, reply)

	case "/status":
		pending, sent, away := t.store.GetStats()
		statusStr := "ARMED 🔒"
		if !away {
			statusStr = "DISARMED 🟢"
		}

		uptime := time.Since(t.startTime).Truncate(time.Second)

		reply := fmt.Sprintf("💻 <b>lap-dog Security Agent Status</b>\n\n"+
			"<b>Host:</b> <code>%s</code>\n"+
			"<b>Device ID:</b> <code>%s</code>\n"+
			"<b>Away Mode:</b> %s\n"+
			"<b>Pending Queue:</b> %d\n"+
			"<b>Total Sent History:</b> %d\n"+
			"<b>Uptime:</b> %s",
			t.cfg.Hostname, t.cfg.DeviceID, statusStr, pending, sent, uptime)
		_ = t.SendMessage(chatID, reply)

	case "/update", "/checkupdate":
		_ = t.SendMessage(chatID, "🔍 Checking GitHub for lap-dog updates...")
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			result, err := updater.CheckUpdate(ctx, t.version, updater.DefaultRepo)
			if err != nil {
				errMsg := fmt.Sprintf("⚠️ <b>Failed to check for updates:</b>\n<code>%s</code>", err.Error())
				_ = t.SendMessage(chatID, errMsg)
				return
			}

			msg := updater.FormatTelegramMessage(result, t.cfg.Hostname, t.cfg.DeviceID)
			_ = t.SendMessage(chatID, msg)
		}()

	case "/test":
		testEvt := event.SecurityEvent{
			ID:        fmt.Sprintf("test-%d", time.Now().Unix()),
			Timestamp: time.Now(),
			DeviceID:  t.cfg.DeviceID,
			Hostname:  t.cfg.Hostname,
			Platform:  t.cfg.Hostname,
			EventType: event.LoginFailure,
			Username:  "test_user",
			Source:    "Telegram /test command",
			Severity:  event.SeverityMedium,
			Details:   "This is a test notification from lap-dog.",
		}
		_ = t.SendMessage(chatID, testEvt.FormatTelegramHTML())

	case "/help", "/start":
		reply := "🐕 <b>lap-dog Security Agent Commands</b>\n\n" +
			"/away - Arm monitoring (away mode ON)\n" +
			"/back - Disarm monitoring (away mode OFF)\n" +
			"/status - Show current agent metrics & device state\n" +
			"/update - Check for latest release & upgrade instructions\n" +
			"/test - Trigger a test alert notification\n" +
			"/help - Display this command menu"
		_ = t.SendMessage(chatID, reply)
	}
}

// StartPeriodicUpdateChecker periodically checks GitHub for new releases and notifies Telegram
func (t *TelegramNotifier) StartPeriodicUpdateChecker(ctx context.Context) {
	if t.cfg.TelegramBotToken == "" || t.cfg.TelegramChatID == 0 {
		return
	}

	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()

	checkAndNotify := func() {
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		result, err := updater.CheckUpdate(checkCtx, t.version, updater.DefaultRepo)
		if err != nil {
			log.Printf("[Notifier] Update check failed: %v", err)
			return
		}

		if result.UpdateAvailable {
			lastNotified := t.store.GetLastNotifiedVersion()
			if result.LatestVersion != lastNotified {
				log.Printf("[Notifier] New lap-dog release detected: %s (current: %s)", result.LatestVersion, t.version)
				msg := updater.FormatTelegramMessage(result, t.cfg.Hostname, t.cfg.DeviceID)
				if err := t.SendMessage(t.cfg.TelegramChatID, msg); err == nil {
					_ = t.store.SetLastNotifiedVersion(result.LatestVersion)
				}
			}
		}
	}

	// Initial check 30 seconds after daemon starts
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
		checkAndNotify()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkAndNotify()
		}
	}
}

