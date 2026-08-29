package main

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestProductionReceipt(t *testing.T) {
	receipt, err := os.ReadFile("../../artifacts/dinax-family-400m/cure-mark.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestAlteredReceiptFails(t *testing.T) {
	receipt, err := os.ReadFile("../../artifacts/dinax-family-400m/cure-mark.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt[len(receipt)-3] ^= 1
	if err := validateReceipt(receipt); err == nil {
		t.Fatal("altered receipt was accepted")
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
