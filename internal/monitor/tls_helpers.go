package monitor

import (
	"crypto/tls"
	"fmt"
	"math"
	"time"
)

func applyTLSMetadata(result *Result, state tls.ConnectionState) {
	if len(state.PeerCertificates) == 0 {
		return
	}

	notAfter := state.PeerCertificates[0].NotAfter.UTC()
	daysRemaining := int(math.Floor(time.Until(notAfter).Hours() / 24))
	tlsValid := len(state.VerifiedChains) > 0
	result.TLSValid = &tlsValid
	result.TLSNotAfter = &notAfter
	result.TLSDaysRemaining = &daysRemaining
}

func finalizeTLSResult(result *Result, okMessage string, warningDays int) (Status, string) {
	if result.TLSNotAfter != nil && result.TLSNotAfter.Before(time.Now()) {
		return StatusDown, "certificate expired"
	}
	if result.TLSDaysRemaining == nil {
		return StatusUp, okMessage
	}

	daysRemaining := *result.TLSDaysRemaining
	if daysRemaining < 0 {
		return StatusDown, fmt.Sprintf("certificate expired %d days ago", -daysRemaining)
	}
	if daysRemaining <= warningDays {
		return StatusDegraded, fmt.Sprintf("%s; certificate expires in %d days", okMessage, daysRemaining)
	}

	return StatusUp, okMessage
}
