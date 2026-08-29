package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	listenAddress      = "192.168.77.2:3232"
	receiptPath        = "/vendor/etc/curebox/receipt.json"
	recoveryJournal    = "/cache/dinax-cure-final-v13-result.txt"
	receiptHTTPPath    = "/.well-known/curebox/v1/receipt"
	expectedReceiptSHA = "813b6df3d0458bffd74d3985e2ceae0db872328dc1b1f9041e0f807440e5797c"
	maxReceiptBytes    = 64 * 1024
	maxJournalBytes    = 1024 * 1024
)

var requiredJournalLines = []string{
	"READBACK partition=vendor bytes=419430400 sha256=ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6 status=PASS",
	"WRITE partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS",
	"READBACK partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS",
}

func readDirectRegularFile(path string, maxBytes int64, expectedMode os.FileMode) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm() != expectedMode {
		return nil, fmt.Errorf("unsafe metadata for %s", path)
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || before.Size() > maxBytes {
		return nil, fmt.Errorf("unsafe ownership, links, or size for %s", path)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("file identity changed while opening")
	}
	content, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(content)) > maxBytes {
		return nil, errors.New("file read failed or exceeded limit")
	}
	return content, nil
}

func validateEvidence(receipt, journal []byte) error {
	wanted, _ := hex.DecodeString(expectedReceiptSHA)
	actual := sha256.Sum256(receipt)
	if subtle.ConstantTimeCompare(actual[:], wanted) != 1 {
		return errors.New("receipt hash mismatch")
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(journal), "\r", "")), "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "RESULT=PASS" {
		return errors.New("recovery journal has no final PASS")
	}
	for _, required := range requiredJournalLines {
		found := false
		for _, line := range lines {
			if line == required {
				found = true
				break
			}
		}
		if !found {
			return errors.New("recovery journal is incomplete")
		}
	}
	return nil
}

func verifiedReceipt() ([]byte, error) {
	receipt, err := readDirectRegularFile(receiptPath, maxReceiptBytes, 0o444)
	if err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	journal, err := readDirectRegularFile(recoveryJournal, maxJournalBytes, 0o600)
	if err != nil {
		return nil, fmt.Errorf("recovery journal: %w", err)
	}
	if err := validateEvidence(receipt, journal); err != nil {
		return nil, err
	}
	return receipt, nil
}

func receiptHandler(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.URL.Path != receiptHTTPPath || request.URL.RawQuery != "" {
		http.NotFound(response, request)
		return
	}
	receipt, err := verifiedReceipt()
	if err != nil {
		http.Error(response, "cure receipt unavailable", http.StatusServiceUnavailable)
		return
	}
	response.Header().Set("Content-Type", "application/vnd.curebox.receipt+json; version=1")
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.Header().Set("Content-Length", fmt.Sprintf("%d", len(receipt)))
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write(receipt)
}

func listenErrorIsRetryable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}

func serveReceiptHTTP() error {
	server := &http.Server{
		Addr:              listenAddress,
		Handler:           http.HandlerFunc(receiptHandler),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    4 * 1024,
	}
	return server.ListenAndServe()
}

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("cure mark publisher must run as root")
	}
	if _, err := verifiedReceipt(); err != nil {
		log.Fatalf("cure mark unavailable: %v", err)
	}
	for {
		err := serveReceiptHTTP()
		if !listenErrorIsRetryable(err) {
			log.Fatal(err)
		}
		log.Printf("receipt address not assigned yet; retrying: %v", err)
		time.Sleep(2 * time.Second)
	}
}
