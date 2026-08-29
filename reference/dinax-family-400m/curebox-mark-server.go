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
	receiptHTTPPath   = "/.well-known/curebox/v1/receipt"
	expectedReceiptID = "dinax-hi3798mv310-family-400m-v1-20260828"
	expectedBundleID  = "dinax-hi3798mv310-family-400m-v1"
	expectedSystem    = "8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194"
	expectedVendor    = "ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6"
	expectedLauncher  = "05dd9c15c54f363de54858407c99b4653e274739da98a9d21d73879845e9727b"
	publicKeyBase64   = "EyS9RJPo1yS0UTATmCgqIiXGdgC9t7GbX/SrrsGu7hw="
	maxReceiptBytes   = 64 * 1024
)

// These small immutable files bind the mark to the cured family payload
// without depending on /cache, /data, a build fingerprint, or a self-hash of
// the vendor image containing this publisher.
var requiredFiles = map[string]string{
	"/init.bigfish.rc":                    "d0d5a4ec4b6d638cdf647cd4bc5cf96bc47530e3e7218d4699db477b0cef9dc5",
	"/system/etc/prop.default":            "dc079e2388649bfc2f62aa773aa73d2d72f8a27916b0c2e37bdd17508109c62b",
	"/vendor/etc/dinax-maintenance.sh":    "68abc3cad07a897a401d5f596d4dadbbde489101f80b29d164867a352853572d",
	"/vendor/etc/init/hw/init.bigfish.rc": "a6a7590d1390e5d7be2af061b5bfa89b9ae3e9d7cb8efd08f0db32187b8b82d5",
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

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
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
		return errors.New("receipt payload does not match the 400M family cure")
	}
	return nil
}

func validateInstalledState() error {
	for path, expected := range requiredFiles {
		actual, err := hashFile(path)
		if err != nil || actual != expected {
			return fmt.Errorf("cured file mismatch: %s", path)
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
	if err := validateInstalledState(); err != nil {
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
		Addr: listenAddress, Handler: http.HandlerFunc(receiptHandler),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second,
		MaxHeaderBytes: 4 * 1024,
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
