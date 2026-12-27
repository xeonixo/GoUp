package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	defaultRawResultRetentionDays = 30
	// The latency detail chart reads raw results for up to 7 days (history_handlers.go).
	minRawResultRetentionDays       = 7
	maxRawResultRetentionDays       = 90
	hourlyRollupRetentionDays       = 90 // covers hourly-granularity consumers: dashboard trends ≤30d, metrics windows, SLA reports ≤90d; longer ranges read daily rollups
	defaultStoreEventRetentionDays  = 365
	maintenanceInterval             = 6 * time.Hour
	retentionRunInterval            = 24 * time.Hour
	hourlyRollupBackfillSettingKey  = "hourly_rollup_backfill_v2_completed_at"
	hourlyRollupMinRepairSettingKey = "hourly_rollup_min_repair_v1_completed_at"
	lastRetentionRunSettingKey      = "last_raw_retention_run_at"
	lastRollupRetentionRunSetting   = "last_hourly_rollup_retention_run_at"
	lastEventRetentionRunSetting    = "last_event_retention_run_at"
	lastOptimizeMonthSettingKey     = "last_sqlite_optimize_month"
)

type MaintenanceResult struct {
	BackfilledHourlyRollups   bool
	DeletedRawResults         int64
	DeletedHourlyRollups      int64
	DeletedStateEvents        int64
	DeletedNotificationEvents int64
	Optimized                 bool
	// Vacuumed reports the one-time full VACUUM that enables incremental auto-vacuum.
	Vacuumed bool
	// CompactionSkipped holds the reason when compaction could not run, e.g. low disk space.
	CompactionSkipped string
}

type MaintenanceOptions struct {
	StateEventRetentionDays        int
	NotificationEventRetentionDays int
	RawResultRetentionDays         int
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func MaintenanceInterval() time.Duration {
	return maintenanceInterval
}

func (s *Store) RunMaintenance(ctx context.Context, now time.Time, options ...MaintenanceOptions) (MaintenanceResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	opts := normalizeMaintenanceOptions(options...)

	result := MaintenanceResult{}
	started := time.Now()

	// Each step runs even if another one fails, except where a step deletes the
	// only source of an earlier one: then the data must stay until that succeeds.
	var errs []error
	run := func(step func() error) bool {
		if ctx.Err() != nil {
			return false
		}
		err := step()
		if err != nil {
			errs = append(errs, err)
		}
		return err == nil
	}

	run(func() error { return s.ensureRollupBucketFormat(ctx, now) })
	hourlyOK := run(func() (err error) {
		result.BackfilledHourlyRollups, err = s.ensureHourlyRollupBackfill(ctx, now)
		return err
	})
	dailyOK := run(func() error {
		_, err := s.ensureDailyRollupBackfill(ctx, now)
		return err
	})
	run(func() error { return s.ensureHourlyRollupMinRepair(ctx, now) })
	fromHourlyOK := dailyOK && run(func() error { return s.ensureDailyRollupsFromHourly(ctx, now) })

	if hourlyOK && dailyOK {
		run(func() (err error) {
			result.DeletedRawResults, err = s.pruneRawResultsIfDue(ctx, now, opts.RawResultRetentionDays)
			return err
		})
	}
	if fromHourlyOK {
		run(func() (err error) {
			result.DeletedHourlyRollups, err = s.pruneHourlyRollupsIfDue(ctx, now)
			return err
		})
	}
	run(func() error {
		_, err := s.pruneDailyRollupsIfDue(ctx, now)
		return err
	})
	run(func() (err error) {
		result.DeletedStateEvents, result.DeletedNotificationEvents, err = s.pruneEventsIfDue(ctx, now, opts)
		return err
	})
	run(func() (err error) {
		result.Optimized, err = s.optimizeIfDue(ctx, now)
		return err
	})
	run(func() error { return s.pruneOldNotificationRetries(ctx, now) })
	run(func() (err error) {
		result.Vacuumed, err = compactDatabase(ctx, s.db)
		if errors.Is(err, ErrInsufficientDiskSpace) {
			result.CompactionSkipped = err.Error()
			return nil
		}
		return err
	})

	if ctx.Err() != nil {
		return result, ctx.Err() // stopped, not failed
	}
	err := errors.Join(errs...)
	s.lastMaintenance.Store(&MaintenanceRun{
		At: time.Now().UTC(), Duration: time.Since(started), CompactionSkipped: result.CompactionSkipped, Err: err,
	})
	return result, err
}

// MaintenanceRun is the outcome of a maintenance run.
type MaintenanceRun struct {
	At                time.Time
	Duration          time.Duration
	CompactionSkipped string
	Err               error
}

// LastMaintenance returns the last run in this process, or nil. It is only kept
// in memory: a full disk is the most likely reason for a failure, and
// maintenance runs at every start.
func (s *Store) LastMaintenance() *MaintenanceRun {
	return s.lastMaintenance.Load()
}

func normalizeMaintenanceOptions(options ...MaintenanceOptions) MaintenanceOptions {
	opts := MaintenanceOptions{
		StateEventRetentionDays:        defaultStoreEventRetentionDays,
		NotificationEventRetentionDays: defaultStoreEventRetentionDays,
		RawResultRetentionDays:         defaultRawResultRetentionDays,
	}
	if len(options) > 0 {
		opts = options[0]
	}
	opts.StateEventRetentionDays = normalizeRetentionDays(opts.StateEventRetentionDays)
	opts.NotificationEventRetentionDays = normalizeRetentionDays(opts.NotificationEventRetentionDays)
	opts.RawResultRetentionDays = NormalizeRawResultRetentionDays(opts.RawResultRetentionDays)
	return opts
}

// NormalizeRawResultRetentionDays clamps the raw check result retention. Older
// data stays available as hourly rollups, so long raw retention mostly costs disk.
func NormalizeRawResultRetentionDays(days int) int {
	if days <= 0 {
		return defaultRawResultRetentionDays
	}
	if days < minRawResultRetentionDays {
		return minRawResultRetentionDays
	}
	if days > maxRawResultRetentionDays {
		return maxRawResultRetentionDays
	}
	return days
}

func normalizeRetentionDays(days int) int {
	if days <= 0 {
		return defaultStoreEventRetentionDays
	}
	return days
}
