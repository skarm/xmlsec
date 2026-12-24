package xades_test

import (
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestRecoveryTrace(t *testing.T) {
	chain, archive, unprotected, tsa := historicalArchivePair(t)
	processes := historicalProcesses(t, chain, tsa)
	at := testcert.Now().Add(48 * time.Hour)
	for _, doc := range []*document.Document{archive, unprotected} {
		_, report, err := processes.Historical.ValidateProcess(t.Context(), xades.ProcessHistorical, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, xades.ValidationEvidence{})
		steps, stamps := report.Steps(), report.Timestamps()
		if doc == unprotected {
			if err == nil || len(stamps) != 1 || len(steps) != 2 || steps[0].Action != "attempt-past-validation" || steps[1].Action != "reject-past-validation" || steps[1].ObjectSHA256 != stamps[0].TokenSHA256 || steps[1].SubIndication != "OUT_OF_BOUNDS_NO_POE" {
				t.Fatal("missing token rejection", err, steps)
			}
			continue
		}
		if err != nil || len(stamps) != 2 || len(steps) != 7 || steps[6].Action != "return-passed" {
			t.Fatal("unexpected recovery", err, steps)
		}
		checkRecovery(t, steps[:3], stamps[0], stamps[1].TokenSHA256, at)
		checkRecovery(t, steps[3:6], stamps[1], scopeDigest(mustSignatureValue(t, doc)), at)
	}
}

func checkRecovery(t *testing.T, steps []xades.HistoricalStep, source xades.HistoricalTimestamp, object string, at time.Time) {
	t.Helper()
	extract, attempt, passed := steps[0], steps[1], steps[2]
	if extract.Action != "extract-exact-object-poe" || extract.SourceSHA256 != source.TokenSHA256 || extract.ObjectSHA256 != "" {
		t.Fatal("wrong proof source", extract)
	}
	if attempt.Action != "attempt-past-validation" || attempt.ObjectSHA256 != object || attempt.SubIndication != "OUT_OF_BOUNDS_NO_POE" || !attempt.Before.Equal(at) || !attempt.After.Equal(source.Upper) {
		t.Fatal("wrong past validation input", attempt)
	}
	if passed.Action != "past-signature-validation" || passed.ObjectSHA256 != object || passed.SourceSHA256 != "" {
		t.Fatal("wrong recovery decision", passed)
	}
}
