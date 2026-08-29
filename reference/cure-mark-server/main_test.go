package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

func completeJournal() []byte {
	return []byte(strings.Join(append(requiredJournalLines, "RESULT=PASS"), "\n") + "\n")
}

func TestValidateEvidenceAcceptsExactReceiptAndCompleteJournal(t *testing.T) {
	receipt, err := os.ReadFile("../../artifacts/rc8/cure-mark.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEvidence(receipt, completeJournal()); err != nil {
		t.Fatalf("expected exact evidence to pass: %v", err)
	}
}

func TestValidateEvidenceRejectsAlteredReceipt(t *testing.T) {
	receipt, err := os.ReadFile("../../artifacts/rc8/cure-mark.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt[len(receipt)-2] ^= 1
	if err := validateEvidence(receipt, completeJournal()); err == nil {
		t.Fatal("expected altered receipt to fail")
	}
}

func TestValidateEvidenceRejectsIncompleteJournal(t *testing.T) {
	receipt, err := os.ReadFile("../../artifacts/rc8/cure-mark.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEvidence(receipt, []byte("RESULT=PASS\n")); err == nil {
		t.Fatal("expected incomplete journal to fail")
	}
}

func TestListenRetriesOnlyWhileFixedAddressIsUnavailable(t *testing.T) {
	if !listenErrorIsRetryable(fmt.Errorf("listen failed: %w", syscall.EADDRNOTAVAIL)) {
		t.Fatal("address-not-available must be retried")
	}
	if listenErrorIsRetryable(syscall.EADDRINUSE) {
		t.Fatal("address-in-use must fail closed")
	}
}
