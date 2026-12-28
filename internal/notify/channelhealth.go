package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	emailnotify "goup/internal/notify/email"
	matrixnotify "goup/internal/notify/matrix"
	webpushnotify "goup/internal/notify/webpush"
	store "goup/internal/store/sqlite"
)

const (
	// channelFaultAfter undelivered notifications in a row make a channel count as broken.
	channelFaultAfter = 3
	// channelRetriesDone is the grace before a failed notification counts toward channel health.
	// Current alerts may still be pending; a later success marks the channel as recovered.
	channelRetriesDone = 20 * time.Minute
	// channelWarningInterval repeats the warning; channelWarningRetry applies if none got through.
	channelWarningInterval = 24 * time.Hour
	channelWarningRetry    = time.Hour
)

// CheckChannels finds notification channels that no longer deliver, warns the tenant admins once a
// day on another channel, and tells them when the channel works again.
func CheckChannels(ctx context.Context, logger *slog.Logger, controlStore *store.ControlPlaneStore, appStore *store.Store, opts Options, now time.Time) error {
	known, err := appStore.ChannelFaults(ctx)
	if err != nil {
		return err
	}
	deliveries, err := appStore.ListChannelDeliveries(ctx, now.Add(-channelRetriesDone))
	if err != nil {
		return err
	}
	before := make(map[int64]store.ChannelFault, len(known))
	for _, fault := range known {
		before[fault.EndpointID] = fault
	}

	// A channel that was removed or switched off is dropped here without a message.
	faults := []store.ChannelFault{}
	var checkErrs []error
	for _, d := range deliveries {
		fault, wasBroken := before[d.EndpointID]
		used, err := channelInUse(ctx, controlStore, opts.TenantID, d.Kind, d.EndpointID)
		// Nobody gets anything through a channel whose secrets are unreadable. That is certain
		// without waiting for failed notifications.
		unreadable := errors.Is(err, store.ErrSecretUnreadable)
		if err != nil && !unreadable {
			// Not known right now: keep what was known and go on with the other channels.
			checkErrs = append(checkErrs, fmt.Errorf("%s: %w", d.Kind, err))
			if wasBroken {
				faults = append(faults, fault)
			}
			continue
		}
		if !used || (d.Failures < channelFaultAfter && !wasBroken && !unreadable) {
			continue
		}
		// An unreadable secret fails before anything was sent, so a channel needs one successful
		// delivery (LastOKID > 0) before it may count as working again.
		recovered := wasBroken && !unreadable && d.LastOKID > 0 && d.LastOKID >= fault.FirstFailureID
		if recovered {
			if fault.Announced {
				if err := sendChannelMessage(ctx, controlStore, opts, fault, "recovered"); err != nil {
					logger.Warn("announce working notification channel failed", "tenant", opts.TenantSlug, "channel", fault.Kind, "error", err)
				}
			}
			logger.Info("notification channel works again", "tenant", opts.TenantSlug, "channel", fault.Kind, "endpoint_id", fault.EndpointID)
			if d.Failures < channelFaultAfter {
				continue
			}
			wasBroken = false
		}
		if !wasBroken {
			fault = store.ChannelFault{EndpointID: d.EndpointID, Kind: d.Kind, FirstFailureID: d.FirstFailureID, Since: d.Since}
			if fault.Since.IsZero() {
				fault.Since = now
			}
		}
		fault.Name = d.Name
		// Old events are pruned; a broken channel stays broken until something gets through.
		if d.Failures > 0 {
			fault.Failures = max(fault.Failures, d.Failures)
			fault.Error = d.Error
			if fault.FirstFailureID == 0 { // began with an unreadable secret
				fault.FirstFailureID = d.FirstFailureID
			}
		}
		if unreadable {
			fault.Error = err.Error()
		}
		if !now.Before(fault.NextWarning) {
			if err := sendChannelMessage(ctx, controlStore, opts, fault, "broken"); err != nil {
				fault.NextWarning = now.Add(channelWarningRetry)
				logger.Error("notification channel is broken and no other channel could deliver the warning", "tenant", opts.TenantSlug, "channel", fault.Kind, "endpoint_id", fault.EndpointID, "since", fault.Since, "error", err)
			} else {
				fault.Announced = true
				fault.NextWarning = now.Add(channelWarningInterval)
				logger.Warn("notification channel is broken, tenant admins warned", "tenant", opts.TenantSlug, "channel", fault.Kind, "endpoint_id", fault.EndpointID, "since", fault.Since)
			}
		}
		faults = append(faults, fault)
	}
	if len(faults) > 0 || len(known) > 0 {
		checkErrs = append(checkErrs, appStore.SaveChannelFaults(ctx, faults))
	}
	return errors.Join(checkErrs...)
}

// channelInUse reports whether anybody receives messages on the channel. Mail that was never set up
// is not a fault. The error wraps store.ErrSecretUnreadable if the channel is in use but its stored
// secrets cannot be decrypted.
func channelInUse(ctx context.Context, controlStore *store.ControlPlaneStore, tenantID int64, kind string, endpointID int64) (bool, error) {
	unreadable := func(what string) error { return fmt.Errorf("%s: %w", what, store.ErrSecretUnreadable) }
	switch kind {
	case "matrix":
		targets, err := controlStore.ListTenantMatrixNotificationTargets(ctx, tenantID)
		for _, target := range targets {
			if target.Unreadable {
				return true, unreadable("matrix access token")
			}
		}
		return len(targets) > 0, err
	case "email":
		cfg, err := controlStore.GetGlobalSMTPDeliveryConfig(ctx)
		if errors.Is(err, store.ErrSecretUnreadable) {
			return true, unreadable("smtp password")
		}
		if err != nil || !emailnotify.Configured(cfg) {
			return false, err
		}
		recipients, err := controlStore.ListTenantNotificationRecipients(ctx, tenantID)
		return len(recipients) > 0, err
	case webpushnotify.EndpointKind:
		targets, err := controlStore.ListTenantPushTargets(ctx, tenantID, false)
		for _, target := range targets {
			if target.Unreadable {
				return true, unreadable("push device keys")
			}
		}
		return len(targets) > 0, err
	}
	return true, nil
}

// ChannelFaultText returns the title and the text for "broken" or "recovered".
func ChannelFaultText(translations map[string]string, fault store.ChannelFault, event string) (title, text string) {
	channel := map[string]string{"matrix": "Matrix", "email": translations["channel_alert.email"], webpushnotify.EndpointKind: "Web Push"}[fault.Kind]
	if channel == "" {
		channel = strings.TrimSpace("Webhook " + fault.Name)
	}
	fill := strings.NewReplacer("{channel}", channel, "{since}", fault.Since.UTC().Format("2006-01-02 15:04")+" UTC", "{count}", fmt.Sprint(fault.Failures), "{error}", fault.Error)
	return fill.Replace(translations["channel_alert."+event+".title"]), fill.Replace(translations["channel_alert."+event+".text"])
}

// sendChannelMessage mails all tenant admins, whatever their alert settings are. If mail is the
// broken channel or fails, it falls back to Matrix and then Web Push.
func sendChannelMessage(ctx context.Context, controlStore *store.ControlPlaneStore, opts Options, fault store.ChannelFault, event string) error {
	url := strings.TrimRight(opts.BaseURL, "/") + "/" + opts.TenantSlug + "/"
	message := func(language string) (string, string) {
		title, text := ChannelFaultText(emailnotify.Translations(language), fault, event)
		return title + " (" + opts.TenantSlug + ")", text
	}
	// The recovery may also use the channel that works again.
	usable := func(kind string) bool { return event == "recovered" || fault.Kind != kind }
	errs := []error{errors.New("no channel left")}

	if usable("email") {
		cfg, err := controlStore.GetGlobalSMTPDeliveryConfig(ctx)
		if err == nil && emailnotify.Configured(cfg) {
			recipients, listErr := controlStore.ListTenantAdminRecipients(ctx, opts.TenantID)
			err = listErr
			sent := 0
			for _, recipient := range recipients {
				title, text := message(recipient.PreferredLanguage)
				if sendErr := emailnotify.SendText(ctx, cfg, recipient.Email, title, text+"\n\n"+url); sendErr != nil {
					err = sendErr
				} else {
					sent++
				}
			}
			if sent > 0 {
				return nil
			}
		}
		errs = append(errs, err)
	}
	if usable("matrix") {
		targets, err := controlStore.ListTenantAdminMatrixNotificationTargets(ctx, opts.TenantID)
		sent := 0
		for _, target := range targets {
			if target.Unreadable {
				err = fmt.Errorf("matrix access token: %w", store.ErrSecretUnreadable)
				continue
			}
			title, text := message(target.PreferredLanguage)
			if sendErr := matrixnotify.New(target.HomeserverURL, target.AccessToken, target.RoomID).SendMessage(ctx, title+"\n"+text+"\n"+url); sendErr != nil {
				err = sendErr
			} else {
				sent++
			}
		}
		if sent > 0 {
			return nil
		}
		errs = append(errs, err)
	}
	if usable(webpushnotify.EndpointKind) {
		targets, err := controlStore.ListTenantPushTargets(ctx, opts.TenantID, true)
		sent := 0
		for _, target := range targets {
			title, text := message(target.PreferredLanguage)
			payload, _ := json.Marshal(webpushnotify.Payload{Title: title, Body: text, URL: "/" + opts.TenantSlug + "/", Tag: fmt.Sprintf("goup-channel-%d-%d", opts.TenantID, fault.EndpointID)})
			for _, result := range webpushnotify.NewSender(controlStore, opts.BaseURL).Deliver(ctx, []store.PushSubscription{target.PushSubscription},
				func(store.PushSubscription) []byte { return payload },
				func(store.PushSubscription) webpushnotify.SendOptions {
					return webpushnotify.SendOptions{TTL: 24 * 3600, Urgency: webpushnotify.UrgencyHigh}
				}) {
				if result.Err != nil {
					err = result.Err
				} else if !result.Gone {
					sent++
				}
			}
		}
		if sent > 0 {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
