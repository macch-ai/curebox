package main

import (
	"fmt"
	"syscall"
	"testing"
)

func TestListenRetriesOnlyWhileFixedAddressIsUnavailable(t *testing.T) {
	if !listenErrorIsRetryable(fmt.Errorf("listen failed: %w", syscall.EADDRNOTAVAIL)) {
		t.Fatal("address-not-available must be retried")
	}
	if listenErrorIsRetryable(syscall.EADDRINUSE) {
		t.Fatal("address-in-use must fail closed")
	}
}
