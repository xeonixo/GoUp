package statuspage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"goup/internal/monitor"
	"goup/internal/notify/delivery"
	emailnotify "goup/internal/notify/email"
	store "goup/internal/store/sqlite"
	"goup/web"
)

const (
	EndpointKind         = "status_page_email"
	EndpointName         = "status-page-subscriptions"
	EventType            = "status_page_incident_email"
	defaultEmailLanguage = "en"
)

type subscriptionStore interface {
	GetStatusPageSettings(ctx context.Context) (store.StatusPageSettings, error)
	ListConfirmedStatusPageSubscribersForMonitor(ctx context.Context, monitorID int64) ([]store.StatusPageSubscription, error)
	StatusPageDisplayNameForMonitor(ctx context.Context, monitorID int64) (string, bool, error)
}

type smtpSource interface {
	GetGlobalSMTPDeliveryConfig(ctx context.Context) (store.GlobalSMTPDeliveryConfig, error)
}

// Notifier emails confirmed status-page subscribers on public down/recovery events.
// It never includes targets, hosts, or cause details.
type Notifier struct {
	controlStore smtpSource
	appStore     subscriptionStore
	endpointID   int64
	baseURL      string
	tenantSlug   string
	sendMail     func(ctx context.Context, cfg store.GlobalSMTPDeliveryConfig, m emailnotify.Message) error
}

func NewNotifier(controlStore smtpSource, appStore subscriptionStore, endpointID int64, baseURL, tenantSlug string) *Notifier {
	return &Notifier{
		controlStore: controlStore,
		appStore:     appStore,
		endpointID:   endpointID,
		baseURL:      strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		tenantSlug:   strings.TrimSpace(tenantSlug),
		sendMail:     emailnotify.Send,
	}
}

func (n *Notifier) Enabled() bool {
	return n != nil && n.endpointID > 0 && n.controlStore != nil && n.appStore != nil
}

func (n *Notifier) EndpointID() int64 {
	if n == nil {
		return 0
	}
	return n.endpointID
}

func (n *Notifier) EventType() string {
	return EventType
}

func (n *Notifier) Notify(ctx context.Context, transition monitor.Transition) error {
	if !n.Enabled() {
		return nil
	}
	if transition.Reminder || transition.CatchUp {
		return monitor.ErrNoRecipients
	}
	if transition.Current != monitor.StatusDown && transition.Current != monitor.StatusUp {
		return monitor.ErrNoRecipients
	}
	if transition.Current == monitor.StatusUp && transition.Previous != monitor.StatusDown && transition.Previous != monitor.StatusDegraded {
		return monitor.ErrNoRecipients
	}

	settings, err := n.appStore.GetStatusPageSettings(ctx)
	if err != nil {
		return err
	}
	if !settings.Enabled {
		return monitor.ErrNoRecipients
	}
	displayName, onPage, err := n.appStore.StatusPageDisplayNameForMonitor(ctx, transition.Monitor.ID)
	if err != nil {
		return err
	}
	if !onPage || strings.TrimSpace(displayName) == "" {
		return monitor.ErrNoRecipients
	}

	subscribers, err := n.appStore.ListConfirmedStatusPageSubscribersForMonitor(ctx, transition.Monitor.ID)
	if err != nil {
		return err
	}
	if len(subscribers) == 0 {
		return monitor.ErrNoRecipients
	}

	deliveryCfg, err := n.controlStore.GetGlobalSMTPDeliveryConfig(ctx)
	if err != nil {
		return fmt.Errorf("load smtp delivery config: %w", err)
	}
	if strings.TrimSpace(deliveryCfg.Settings.Host) == "" || strings.TrimSpace(deliveryCfg.Settings.FromEmail) == "" {
		return fmt.Errorf("smtp host/from not configured")
	}
	if strings.TrimSpace(deliveryCfg.Password) == "" {
		return fmt.Errorf("smtp password not configured")
	}

	statusURL := n.baseURL + "/"
	if n.tenantSlug != "" {
		statusURL = n.baseURL + "/" + n.tenantSlug + "/status"
	}

	// Known limit: one connection per mail, three at a time. Long lists take several retry sweeps; send
	// several mails per connection if that becomes too slow.
	var rejected, sent atomic.Int64
	err = delivery.Each(ctx, delivery.SharedServer, subscribers,
		func(sub store.StatusPageSubscription) string {
			return delivery.Key(EventType, n.tenantSlug, sub.ID, transition)
		},
		func(ctx context.Context, sub store.StatusPageSubscription) error {
			tr := translationsForLanguage(sub.Language)
			subject, body := buildIncidentMail(transition, displayName, statusURL, sub.UnsubscribeTokenHash, n.tenantSlug, n.baseURL, tr)
			err := n.sendMail(ctx, deliveryCfg, emailnotify.Message{To: sub.Email, Subject: subject, Body: body})
			if err == nil {
				sent.Add(1)
				return nil
			}
			// A permanently rejected address is not worth a retry. It only fails the delivery if no
			// subscriber could be reached at all.
			if errors.Is(err, emailnotify.ErrRecipientRejected) {
				rejected.Add(1)
				slog.Warn("mail server rejects a status page subscriber", "tenant", n.tenantSlug, "subscription_id", sub.ID, "error", err)
				return nil
			}
			return fmt.Errorf("%s: %w", sub.Email, err)
		})
	if err != nil {
		return fmt.Errorf("status page email delivery failed: %w", err)
	}
	if rejected.Load() > 0 && sent.Load() == 0 {
		return fmt.Errorf("status page email delivery failed: the mail server rejects every subscriber address")
	}
	return nil
}

func buildIncidentMail(transition monitor.Transition, displayName, statusURL, unsubToken, tenantSlug, baseURL string, tr map[string]string) (subject, body string) {
	name := strings.TrimSpace(displayName)
	var eventKey, eventFallback string
	switch transition.Current {
	case monitor.StatusDown:
		eventKey = "email.status_subscribe.incident_down"
		eventFallback = "{name} is experiencing an outage"
		subject = formatMail(tr, "email.status_subscribe.incident_down_subject", "Outage: {name}", map[string]string{"name": name})
	default:
		eventKey = "email.status_subscribe.incident_up"
		eventFallback = "{name} has recovered"
		subject = formatMail(tr, "email.status_subscribe.incident_up_subject", "Recovered: {name}", map[string]string{"name": name})
	}
	lines := []string{
		formatMail(tr, eventKey, eventFallback, map[string]string{"name": name}),
		"",
		formatMail(tr, "email.status_subscribe.incident_time", "Time: {time}", map[string]string{
			"time": transition.CheckedAt.UTC().Format("2006-01-02 15:04 UTC"),
		}),
		formatMail(tr, "email.status_subscribe.incident_link", "Status page: {link}", map[string]string{"link": statusURL}),
	}
	if unsub := BuildUnsubscribeURL(baseURL, tenantSlug, unsubToken); unsub != "" {
		lines = append(lines, "", formatMail(tr, "email.status_subscribe.unsubscribe", "Unsubscribe: {link}", map[string]string{"link": unsub}))
	}
	return subject, strings.Join(lines, "\n")
}

func formatMail(tr map[string]string, key, fallback string, vars map[string]string) string {
	value := strings.TrimSpace(tr[key])
	if value == "" {
		value = fallback
	}
	for k, v := range vars {
		value = strings.ReplaceAll(value, "{"+k+"}", v)
	}
	return value
}

// BuildUnsubscribeURL builds a public unsubscribe URL from an opaque token.
func BuildUnsubscribeURL(baseURL, tenantSlug, plainToken string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	tenantSlug = strings.TrimSpace(tenantSlug)
	plainToken = strings.TrimSpace(plainToken)
	if baseURL == "" || tenantSlug == "" || plainToken == "" {
		return ""
	}
	return baseURL + "/" + tenantSlug + "/status/subscribe/unsubscribe?token=" + url.QueryEscape(plainToken)
}

var (
	translationOnce sync.Once
	translations    map[string]map[string]string
)

func normalizeLanguage(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	if strings.HasPrefix(language, "de") {
		return "de"
	}
	return defaultEmailLanguage
}

func translationsForLanguage(language string) map[string]string {
	translationOnce.Do(func() {
		translations = map[string]map[string]string{"en": {}, "de": {}}
		for _, lang := range []string{"en", "de"} {
			payload, err := web.FS.ReadFile("i18n/" + lang + ".json")
			if err != nil {
				continue
			}
			items := make(map[string]string)
			if err := json.Unmarshal(payload, &items); err != nil {
				continue
			}
			translations[lang] = items
		}
	})
	language = normalizeLanguage(language)
	fallback := translations[defaultEmailLanguage]
	selected := translations[language]
	merged := make(map[string]string, len(fallback)+len(selected))
	for k, v := range fallback {
		merged[k] = v
	}
	for k, v := range selected {
		merged[k] = v
	}
	return merged
}
