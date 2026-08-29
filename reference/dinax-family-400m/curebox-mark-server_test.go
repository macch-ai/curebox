package main

import (
	"os"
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
