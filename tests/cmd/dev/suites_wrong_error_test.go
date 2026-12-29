package main

import (
	"context"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestSuiteWrongErrorDiagnostic(t *testing.T) {
	t.Parallel()

	const (
		wrong = `<error code="XTDE3160"/>`
		exact = `<error code="XPTY0004"/>`
		value = `<assert>/out/*:html</assert>`
	)

	actual := &transform.Error{Code: "XPTY0004"}

	for _, test := range []struct {
		name, kind, assertion string
		execution             error
		status                string
		wrongError            bool
	}{
		{"wrong code", suiteXSLT, wrong, actual, suiteFailed, true},
		{"serialization", suiteXSLT, `<assert-serialization-error code="SERE0003"/>`, actual, suiteFailed, true},
		{"value or error", suiteXSLT, "<any-of>" + value + wrong + "</any-of>", actual, suiteFailed, true},
		{"error or value", suiteXSLT, "<any-of>" + wrong + value + "</any-of>", actual, suiteFailed, true},
		{"exact wins", suiteXSLT, "<any-of>" + wrong + exact + "</any-of>", actual, suitePassed, false},
		{"first failure", suiteXSLT, "<all-of>" + value + wrong + "</all-of>", actual, suiteFailed, false},
		{"first wrong code", suiteXSLT, "<all-of>" + wrong + value + "</all-of>", actual, suiteFailed, true},
		{"unexpected error", suiteXSLT, value, actual, suiteFailed, false},
		{"no error", suiteXSLT, wrong, nil, suiteFailed, false},
		{"untyped error", suiteXSLT, wrong, errors.New("no language code"), suiteFailed, false},
		{"timeout", suiteXSLT, wrong, errors.Join(actual, context.DeadlineExceeded), suiteFailed, false},
		{"QT3", suiteQT3, wrong, actual, suiteFailed, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			node, _, err := decodeSuiteNode([]byte("<test-case><result>"+test.assertion+"</result></test-case>"), "catalog.xml")
			if err != nil {
				t.Fatal(err)
			}

			evaluation := &suiteEvaluation{environment: &preparedSuiteEnvironment{}, err: test.execution}
			var outcome suiteOutcome

			assertionErr := finishSuiteCase(t.Context(), suiteOptions{kind: test.kind}, suiteCase{node: node}, evaluation, &outcome)
			recordSuiteFailure(&outcome, test.execution, assertionErr)
			if outcome.Status != test.status || outcome.WrongError != test.wrongError {
				t.Fatalf("outcome = %+v, want status %q, wrong_error %t", outcome, test.status, test.wrongError)
			}

			if test.wrongError && (outcome.ErrorCode != actual.Code || outcome.FailureCause != "execution-error" || outcome.Kind != "assertion") {
				t.Errorf("lost strict failure details: %+v", outcome)
			}
		})
	}
}

func TestSuiteWrongErrorExpectedCode(t *testing.T) {
	t.Parallel()

	const (
		first = `<error code="XTTE1510"/>`
		last  = `<error code="XTTE1555"/>`
		match = `<error code="XTTE1540"/>`
		value = `<assert>true()</assert>`
	)

	for _, test := range []struct{ name, assertion, expected string }{
		{"single", first, "XTTE1510"},
		{"first unsuccessful conjunct", "<all-of>" + first + last + "</all-of>", "XTTE1510"},
		{"first failed value", "<all-of>" + value + first + "</all-of>", ""},
		{"last wrong alternative", "<any-of>" + first + last + value + "</any-of>", "XTTE1555"},
		{"nested", "<any-of>" + first + "<all-of>" + match + last + "</all-of></any-of>", "XTTE1555"},
		{"passing alternative", "<any-of>" + first + match + "</any-of>", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			node, _, err := decodeSuiteNode([]byte("<test-case><result>"+test.assertion+"</result></test-case>"), "catalog.xml")
			if err != nil {
				t.Fatal(err)
			}

			evaluation := &suiteEvaluation{environment: &preparedSuiteEnvironment{}, err: &transform.Error{Code: "XTTE1540"}}
			var outcome suiteOutcome
			assertionErr := finishSuiteCase(t.Context(), suiteOptions{kind: suiteXSLT}, suiteCase{node: node}, evaluation, &outcome)
			if test.expected != "" && assertionErr == nil {
				t.Fatal("diagnostics accepted a mismatched error")
			}

			if outcome.ExpectedErrorCode != test.expected || outcome.WrongError != (test.expected != "") {
				t.Fatalf("wrong_error=%v expected_error_code=%q, want %q", outcome.WrongError, outcome.ExpectedErrorCode, test.expected)
			}
		})
	}
}
