package matrix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify/delivery"
	store "goup/internal/store/sqlite"
	"goup/web"
)

const defaultMatrixLanguage = "en"

var (
	matrixTranslationOnce sync.Once
	matrixTranslations    map[string]map[string]string
)

func matrixTranslationsForLanguage(language string) map[string]string {
	matrixTranslationOnce.Do(func() {
		matrixTranslations = map[string]map[string]string{"en": {}, "de": {}}
		for _, lang := range []string{"en", "de"} {
			payload, err := web.FS.ReadFile("i18n/" + lang + ".json")
			if err != nil {
				continue
			}
			items := make(map[string]string)
			if err := json.Unmarshal(payload, &items); err != nil {
				continue
			}
			matrixTranslations[lang] = items
		}
	})

	language = normalizeMatrixLanguage(language)
	fallback := matrixTranslations[defaultMatrixLanguage]
	selected := matrixTranslations[language]
	merged := make(map[string]string, len(fallback)+len(selected))
	for k, v := range fallback {
		merged[k] = v
	}
	for k, v := range selected {
		merged[k] = v
	}
	return merged
}

func normalizeMatrixLanguage(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	if strings.HasPrefix(language, "de") {
		return "de"
	}
	return defaultMatrixLanguage
}

func matrixText(translations map[string]string, key, fallback string) string {
	value := strings.TrimSpace(translations[key])
	if value != "" {
		return value
	}
	return fallback
}

// MessageRefStore remembers which Matrix event announced a monitor's current
// outage per notification target, so reminders and recovery can edit that
// message instead of posting new ones. The tenant sqlite store implements it.
type MessageRefStore interface {
	MatrixMessageRef(ctx context.Context, monitorID, targetID int64) (string, error)
	SetMatrixMessageRef(ctx context.Context, monitorID, targetID int64, eventID string) error
	DeleteMatrixMessageRef(ctx context.Context, monitorID, targetID int64) error
}

type Notifier struct {
	client       *Client
	httpClient   *http.Client
	controlStore *store.ControlPlaneStore
	refStore     MessageRefStore
	tenantID     int64
	endpointID   int64
	adminOnly    bool
}

func NewTenantNotifier(controlStore *store.ControlPlaneStore, refStore MessageRefStore, endpointID int64, tenantID int64) *Notifier {
	return &Notifier{controlStore: controlStore, refStore: refStore, endpointID: endpointID, tenantID: tenantID, httpClient: newGuardedHTTPClient()}
}

func NewTenantAdminNotifier(controlStore *store.ControlPlaneStore, refStore MessageRefStore, endpointID int64, tenantID int64) *Notifier {
	return &Notifier{controlStore: controlStore, refStore: refStore, endpointID: endpointID, tenantID: tenantID, adminOnly: true, httpClient: newGuardedHTTPClient()}
}

func (n *Notifier) Enabled() bool {
	if n == nil || n.endpointID <= 0 {
		return false
	}
	if n.controlStore != nil && n.tenantID > 0 {
		return true
	}
	return n.client != nil
}

func (n *Notifier) EndpointID() int64 {
	if n == nil {
		return 0
	}
	return n.endpointID
}

func (n *Notifier) EventType() string {
	return "status_transition"
}

func (n *Notifier) Notify(ctx context.Context, transition monitor.Transition) error {
	if !n.Enabled() {
		return nil
	}

	if n.controlStore != nil && n.tenantID > 0 {
		var (
			targets []store.MatrixNotificationTarget
			err     error
		)
		if n.adminOnly {
			targets, err = n.controlStore.ListTenantAdminMatrixNotificationTargets(ctx, n.tenantID)
		} else {
			targets, err = n.controlStore.ListTenantMatrixNotificationTargets(ctx, n.tenantID)
		}
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return monitor.ErrNoRecipients
		}

		err = delivery.Each(ctx, delivery.OwnServers, targets,
			func(target store.MatrixNotificationTarget) string {
				return delivery.Key(n.EventType(), n.tenantID, target.UserID, transition)
			},
			func(ctx context.Context, target store.MatrixNotificationTarget) error {
				if target.Unreadable {
					return fmt.Errorf("user_id=%d: access token: %w", target.UserID, store.ErrSecretUnreadable)
				}
				client := &Client{
					homeserverURL: strings.TrimSpace(target.HomeserverURL),
					accessToken:   strings.TrimSpace(target.AccessToken),
					roomID:        strings.TrimSpace(target.RoomID),
					httpClient:    n.httpClient,
				}
				plain, formatted := formatTransitionMessage(transition, target.PreferredLanguage)
				if err := n.deliver(ctx, client, transition, target.UserID, plain, formatted); err != nil {
					return fmt.Errorf("user_id=%d: %w", target.UserID, err)
				}
				return nil
			})
		if err != nil {
			return fmt.Errorf("matrix delivery failed: %w", err)
		}
		return nil
	}

	if n.client == nil {
		return fmt.Errorf("matrix client is not initialized")
	}
	plain, formatted := formatTransitionMessage(transition, defaultMatrixLanguage)
	_, err := n.client.SendFormatted(ctx, plain, formatted)
	return err
}

// deliver keeps one Matrix message per outage: a DOWN alert opens a new message
// and is remembered per target; reminders and recoveries edit that message
// instead of adding new ones. Without a usable ref (fresh start, failed initial
// send, edit error) it falls back to a new message so nothing is lost.
func (n *Notifier) deliver(ctx context.Context, client *Client, transition monitor.Transition, targetID int64, plain, formatted string) error {
	monitorID := transition.Monitor.ID
	isDownAlert := transition.Current == monitor.StatusDown && !transition.Reminder
	leavingDown := transition.Previous == monitor.StatusDown && transition.Current != monitor.StatusDown
	openRef := isDownAlert || transition.Reminder
	// Once a message is out, remembering it must neither depend on the time that is left nor fail
	// the delivery: a retry would post it again.
	remember := func(update func(context.Context) error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := update(ctx); err != nil {
			slog.Warn("update matrix message reference failed", "monitor_id", monitorID, "user_id", targetID, "error", err)
		}
	}

	if n.refStore != nil && monitorID > 0 && targetID > 0 && (transition.Reminder || leavingDown) {
		eventID, refErr := n.refStore.MatrixMessageRef(ctx, monitorID, targetID)
		if refErr != nil {
			// Cannot tell whether an outage message exists: prefer a new message
			// (visibility) over a possibly missed edit.
			eventID = ""
		}
		if eventID != "" {
			err := client.EditFormatted(ctx, eventID, plain, formatted)
			if err == nil {
				if leavingDown {
					remember(func(ctx context.Context) error {
						return n.refStore.DeleteMatrixMessageRef(ctx, monitorID, targetID)
					})
				}
				return nil
			}
			if later := (*delivery.RetryLater)(nil); errors.As(err, &later) {
				return err // a new message would hit the same limit
			}
			// Stale ref or rejected edit (e.g. after a restart or a room change):
			// fall through and send a new message.
		}
	}

	eventID, err := client.SendFormatted(ctx, plain, formatted)
	if err != nil {
		return err
	}
	if n.refStore != nil && eventID != "" && openRef && monitorID > 0 && targetID > 0 {
		remember(func(ctx context.Context) error {
			return n.refStore.SetMatrixMessageRef(ctx, monitorID, targetID, eventID)
		})
	}
	return nil
}

// matrixDetailLimit caps the result detail so long error blobs stay readable in
// a chat room.
const matrixDetailLimit = 300

// formatTransitionMessage renders a transition for Matrix. It returns the
// plain-text fallback and the HTML formatted body; user-controlled values are
// HTML-escaped in the formatted body.
func formatTransitionMessage(transition monitor.Transition, language string) (plain string, formatted string) {
	tr := matrixTranslationsForLanguage(language)

	name := transition.Monitor.Name
	kind := strings.TrimSpace(string(transition.Monitor.Kind))
	target := strings.TrimSpace(transition.Monitor.Target)
	group := strings.TrimSpace(transition.Monitor.Group)
	detail := truncateMatrixDetail(transition.ResultDetail)
	checkedAt := transition.CheckedAt.Local().Format("2006-01-02 15:04")

	headlineKey := "matrix.title.transition"
	switch transition.Current {
	case monitor.StatusDown:
		headlineKey = "matrix.title.down"
	case monitor.StatusUp:
		headlineKey = "matrix.title.up"
	case monitor.StatusDegraded:
		headlineKey = "matrix.title.degraded"
	case monitor.StatusUnknown:
		headlineKey = "matrix.title.unknown"
	}

	headline := "status transition"
	if transition.Reminder {
		headline = matrixText(tr, "matrix.reminder.headline", "{emoji} {name}: still DOWN for {duration}")
	} else {
		headline = matrixText(tr, headlineKey, "{emoji} {name}: {previous} → {current}")
	}

	metaParts := make([]string, 0, 4)
	if kind != "" {
		metaParts = append(metaParts, kind)
	}
	if target != "" {
		metaParts = append(metaParts, target)
	}
	if group != "" {
		metaParts = append(metaParts, matrixText(tr, "matrix.group", "Group")+" "+group)
	}
	metaParts = append(metaParts, checkedAt)

	expand := func(template, nameValue string) string {
		emoji := statusEmoji(transition.Current)
		if transition.Reminder {
			emoji = "🔁"
		}
		return strings.NewReplacer(
			"{emoji}", emoji,
			"{name}", nameValue,
			"{previous}", string(transition.Previous),
			"{current}", string(transition.Current),
			"{duration}", monitor.FormatOutageDuration(transition.OutageDuration),
		).Replace(template)
	}

	plainLines := []string{
		expand(headline, name),
		strings.Join(metaParts, " · "),
	}
	if transition.CatchUp {
		plainLines = append(plainLines, matrixText(tr, "matrix.catchup", "Summary after mute or maintenance"))
	}
	if detail != "" {
		plainLines = append(plainLines, matrixText(tr, "matrix.details", "Details")+": "+detail)
	}

	htmlLines := []string{
		expand(headline, "<b>"+html.EscapeString(name)+"</b>"),
	}
	htmlMeta := make([]string, 0, len(metaParts))
	if kind != "" {
		htmlMeta = append(htmlMeta, html.EscapeString(kind))
	}
	if target != "" {
		htmlMeta = append(htmlMeta, "<code>"+html.EscapeString(target)+"</code>")
	}
	if group != "" {
		htmlMeta = append(htmlMeta, html.EscapeString(matrixText(tr, "matrix.group", "Group")+" "+group))
	}
	htmlMeta = append(htmlMeta, checkedAt)
	htmlLines = append(htmlLines, strings.Join(htmlMeta, " · "))
	if transition.CatchUp {
		htmlLines = append(htmlLines, html.EscapeString(matrixText(tr, "matrix.catchup", "Summary after mute or maintenance")))
	}
	if detail != "" {
		htmlLines = append(htmlLines, html.EscapeString(matrixText(tr, "matrix.details", "Details")+": "+detail))
	}

	return strings.Join(plainLines, "\n"), strings.Join(htmlLines, "<br>")
}

func truncateMatrixDetail(detail string) string {
	detail = strings.TrimSpace(detail)
	if len([]rune(detail)) <= matrixDetailLimit {
		return detail
	}
	return strings.TrimSpace(string([]rune(detail)[:matrixDetailLimit])) + " …"
}

func statusEmoji(status monitor.Status) string {
	switch status {
	case monitor.StatusUp:
		return "✅"
	case monitor.StatusDegraded:
		return "⚠️"
	case monitor.StatusUnknown:
		return "❔"
	default:
		return "❌"
	}
}
