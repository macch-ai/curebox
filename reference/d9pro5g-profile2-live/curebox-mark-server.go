package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	listenAddress     = "192.168.77.2:3232"
	receiptPath       = "/vendor/etc/curebox/receipt.json"
	liveJournalPath   = "/vendor/etc/curebox/live-result.txt"
	receiptHTTPPath   = "/.well-known/curebox/v1/receipt"
	expectedReceiptID = "dinax-d9pro5g-profile2-live-v1-20260828"
	expectedBundleID  = "dinax-d9pro5g-profile2-live-v1"
	expectedSystem    = "a30c70f16446168b26c207602184bc3fdf30bbe0d5ed6e11aac62b32b1489700"
	expectedVendor    = "562a5c2f423a351f78b057ec990cb62f40ffa45a4effe6b3ed2561ee8589e525"
	expectedLauncher  = "db9d535ccc3eb6ff4f98419ddd357900be2ff9cc8c4eda3c01799cc3c1df8fa5"
	publicKeyBase64   = "EyS9RJPo1yS0UTATmCgqIiXGdgC9t7GbX/SrrsGu7hw="
	maxReceiptBytes   = 64 * 1024
	maxJournalBytes   = 1024 * 1024
)

var requiredFiles = map[string]string{
	"/init.bigfish.rc":                    "441d679162fb6efcc9a514d739b591f8ddee1982fcaf21cde0163b656e4bccaa",
	"/system/etc/prop.default":            "b06ac5cc4c6a19a43310313788140496dd4fe0ffed31399f761ca8845f4de780",
	"/vendor/etc/dinax-maintenance.sh":    "a6c30c3d6009cc8ab8b205a7ff9290344ccbb3e875eb7a3cf6573ffa8b34f481",
	"/vendor/etc/init/hw/init.bigfish.rc": "e6cddf3a710baa4d5595a1daedbcdcbbb0c09e68c680a8ee61c30085ba9d940d",
}

var requiredAbsent = []string{
	"/system/bin/cmd_root",
	"/system/xbin/su",
	"/system/app/HiMac/HiMac.apk",
	"/system/app/HiMac/oat/arm/HiMac.odex",
	"/system/app/HiMac/oat/arm/HiMac.vdex",
	"/system/app/SysPlugin/SysPlugin.apk",
	"/vendor/preinstall/GetApps.apk",
}

type envelope struct {
	SchemaVersion int    `json:"schemaVersion"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	Signature     string `json:"signature"`
}

type payload struct {
	SchemaVersion  int    `json:"schemaVersion"`
	ReceiptID      string `json:"receiptId"`
	Product        string `json:"product"`
	BundleID       string `json:"bundleId"`
	Result         string `json:"result"`
	Classification string `json:"classification"`
	Target         struct {
		Hardware       string `json:"hardware"`
		SystemSHA256   string `json:"systemSha256"`
		VendorSHA256   string `json:"vendorSha256"`
		LauncherSHA256 string `json:"launcherSha256"`
	} `json:"target"`
	Evidence struct {
		FinalLine string `json:"recoveryJournalFinalLine"`
	} `json:"evidence"`
}

func readDirectRegularFile(path string, maxBytes int64, expectedMode os.FileMode) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != expectedMode {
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

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validateReceipt(raw []byte) error {
	var signed envelope
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&signed); err != nil || signed.SchemaVersion != 1 || signed.KeyID != "macch-curebox-receipts-2026-01" {
		return errors.New("invalid receipt envelope")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil {
		return err
	}
	publicKey, _ := base64.StdEncoding.DecodeString(publicKeyBase64)
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, payloadBytes, signature) {
		return errors.New("receipt signature invalid")
	}
	var content payload
	if err := json.Unmarshal(payloadBytes, &content); err != nil {
		return err
	}
	if content.SchemaVersion != 1 || content.ReceiptID != expectedReceiptID || content.Product != "curebox" || content.BundleID != expectedBundleID || content.Result != "PASS" || content.Classification != "remediated-with-residual-risk" || content.Target.Hardware != "bigfish" || content.Target.SystemSHA256 != expectedSystem || content.Target.VendorSHA256 != expectedVendor || content.Target.LauncherSHA256 != expectedLauncher || content.Evidence.FinalLine != "RESULT=PASS" {
		return errors.New("receipt payload does not match this live cure")
	}
	return nil
}

func validateLiveState(journal []byte) error {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(journal), "\r", "")), "\n")
	required := []string{
		"CUREBOX_TARGET_PROFILE=dinax-d9pro5g-profile2-live-v1",
		"CUREBOX_SYSTEM_MANIFEST_SHA256=" + expectedSystem,
		"CUREBOX_VENDOR_MANIFEST_SHA256=" + expectedVendor,
	}
	if len(lines) == 0 || lines[len(lines)-1] != "RESULT=PASS" {
		return errors.New("live journal has no final PASS")
	}
	for _, wanted := range required {
		found := false
		for _, line := range lines {
			if line == wanted {
				found = true
				break
			}
		}
		if !found {
			return errors.New("live journal is incomplete")
		}
	}
	for path, expected := range requiredFiles {
		actual, err := hashFile(path)
		if err != nil || actual != expected {
			return fmt.Errorf("live file mismatch: %s", path)
		}
	}
	for _, path := range requiredAbsent {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("removed path is present: %s", path)
		}
	}
	return nil
}

func verifiedReceipt() ([]byte, error) {
	receipt, err := readDirectRegularFile(receiptPath, maxReceiptBytes, 0o444)
	if err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	if err := validateReceipt(receipt); err != nil {
		return nil, err
	}
	journal, err := readDirectRegularFile(liveJournalPath, maxJournalBytes, 0o444)
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	if err := validateLiveState(journal); err != nil {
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
