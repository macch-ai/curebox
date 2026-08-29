package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validArchiveEntries() []*zip.File {
	entries := []*zip.File{
		{FileHeader: zip.FileHeader{Name: "META-INF/com/android/metadata", Method: zip.Deflate}},
		{FileHeader: zip.FileHeader{Name: "META-INF/com/google/android/update-binary", Method: zip.Deflate}},
		{FileHeader: zip.FileHeader{Name: "META-INF/com/android/otacert", Method: zip.Deflate}},
	}
	for _, target := range targetPayloads {
		entries = append(entries, &zip.File{FileHeader: zip.FileHeader{
			Name:               target.EntryName,
			Method:             zip.Deflate,
			UncompressedSize64: uint64(target.Partition.Size),
		}})
	}
	return entries
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func TestHashExactReader(t *testing.T) {
	data := bytes.Repeat([]byte("dinax-preflight"), 131_073)
	if err := hashExactReader(bytes.NewReader(data), int64(len(data)), digest(data)); err != nil {
		t.Fatalf("valid stream refused: %v", err)
	}
}

func TestHashExactReaderRejectsShortStream(t *testing.T) {
	data := []byte("short")
	err := hashExactReader(bytes.NewReader(data), int64(len(data)+1), digest(append(append([]byte{}, data...), 0)))
	if err == nil || !strings.Contains(err.Error(), "stream length") {
		t.Fatalf("expected stream-length refusal, got %v", err)
	}
}

func TestHashExactReaderRejectsLongStream(t *testing.T) {
	data := []byte("one-byte-too-long")
	err := hashExactReader(bytes.NewReader(data), int64(len(data)-1), digest(data[:len(data)-1]))
	if err == nil || !strings.Contains(err.Error(), "stream length") {
		t.Fatalf("expected stream-length refusal, got %v", err)
	}
}

func TestHashExactReaderRejectsWrongDigest(t *testing.T) {
	data := []byte("exact-size-wrong-content")
	err := hashExactReader(bytes.NewReader(data), int64(len(data)), strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected digest refusal, got %v", err)
	}
}

func TestClassifyMutableHash(t *testing.T) {
	if got, err := classifyMutableHash("source", "source", "target", false); err != nil || got != "SOURCE" {
		t.Fatalf("source classified as %q", got)
	}
	if got, err := classifyMutableHash("target", "source", "target", false); err != nil || got != "TARGET" {
		t.Fatalf("target classified as %q", got)
	}
	if got, err := classifyMutableHash("partial", "source", "target", true); err != nil || got != "JOURNALED_REPAIR" {
		t.Fatalf("journaled partial classified as %q, err=%v", got, err)
	}
	if got, err := classifyMutableHash("partial", "source", "target", false); err == nil || got != "" {
		t.Fatalf("unjournaled partial accepted as %q, err=%v", got, err)
	}
}

func TestExactWriteIntent(t *testing.T) {
	target := targetPayloads[0].Partition
	line := fmt.Sprintf("WRITE_INTENT partition=%s device=%s bytes=%d sha256=%s", target.Name, target.DevicePath, target.Size, target.SHA256)
	if !hasExactWriteIntent("header\n"+line+"\nfooter\n", target) {
		t.Fatal("exact write intent was not recognized")
	}
	if hasExactWriteIntent(line+" suffix\n", target) {
		t.Fatal("non-exact write intent was accepted")
	}
}

func TestOpenResultLogCreatesAndPreservesJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result")
	if err := os.WriteFile(path, []byte("stale failure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openResultLog(path)
	if err != nil {
		t.Fatalf("safe existing result refused: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(len("stale failure\n")) {
		t.Fatalf("existing journal size changed: %d", info.Size())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "stale failure\n" {
		t.Fatalf("existing journal changed: %q", content)
	}
}

func TestOpenResultLogAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result")
	if err := os.WriteFile(path, []byte("prior intent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openResultLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("new intent\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "prior intent\nnew intent\n" {
		t.Fatalf("journal was not appended: %q", content)
	}
}

func TestOpenResultLogRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "result")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openResultLog(link); err == nil || !strings.Contains(err.Error(), "not a direct regular file") {
		t.Fatalf("expected symlink refusal, got %v", err)
	}
}

func TestReadExistingResultLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result")
	if err := os.WriteFile(path, []byte("WRITE_INTENT test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readExistingResultLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "WRITE_INTENT test\n" {
		t.Fatalf("wrong previous result %q", got)
	}
}

func TestReadExistingResultLogRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte("do not trust"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "result")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readExistingResultLog(link); err == nil || !strings.Contains(err.Error(), "not a direct regular file") {
		t.Fatalf("expected symlink refusal, got %v", err)
	}
}

type failingReader struct {
	read bool
}

func (reader *failingReader) Read(target []byte) (int, error) {
	if reader.read {
		return 0, errors.New("injected read error")
	}
	reader.read = true
	copy(target, "prefix")
	return len("prefix"), nil
}

func TestHashExactReaderRejectsReadFailure(t *testing.T) {
	err := hashExactReader(&failingReader{}, 16, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "stream read") {
		t.Fatalf("expected read-error refusal, got %v", err)
	}
}

func TestCompiledManifest(t *testing.T) {
	if err := validateManifest(exactSpecimen); err != nil {
		t.Fatalf("compiled manifest invalid: %v", err)
	}
	if len(exactSpecimen) != 10 {
		t.Fatalf("unexpected partition count: %d", len(exactSpecimen))
	}
}

func TestCompiledPayloadManifest(t *testing.T) {
	if err := validatePayloadManifest(targetPayloads); err != nil {
		t.Fatalf("compiled payload manifest invalid: %v", err)
	}
	if targetPayloads[0].Partition.Name != "vendor" || targetPayloads[1].Partition.Name != "system" {
		t.Fatalf("unsafe write order: %#v", targetPayloads)
	}
}

func TestPayloadManifestRejectsSystemFirst(t *testing.T) {
	changed := append([]payloadSpec(nil), targetPayloads...)
	changed[0], changed[1] = changed[1], changed[0]
	if err := validatePayloadManifest(changed); err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("expected write-order refusal, got %v", err)
	}
}

func TestPayloadManifestRejectsUnsafeEntry(t *testing.T) {
	changed := append([]payloadSpec(nil), targetPayloads...)
	changed[0].EntryName = "../vendor.img"
	if err := validatePayloadManifest(changed); err == nil || !strings.Contains(err.Error(), "unsafe payload entry") {
		t.Fatalf("expected entry-name refusal, got %v", err)
	}
}

func TestSelectPayloadEntries(t *testing.T) {
	payloads, err := selectPayloadEntries(validArchiveEntries())
	if err != nil {
		t.Fatalf("valid archive shape refused: %v", err)
	}
	if len(payloads) != 2 || payloads["vendor.img"] == nil || payloads["system.img"] == nil {
		t.Fatalf("wrong payload selection: %#v", payloads)
	}
}

func TestSelectPayloadEntriesRejectsDuplicate(t *testing.T) {
	entries := validArchiveEntries()
	entries = append(entries, entries[0])
	if _, err := selectPayloadEntries(entries); err == nil || !strings.Contains(err.Error(), "duplicate ZIP entry") {
		t.Fatalf("expected duplicate refusal, got %v", err)
	}
}

func TestSelectPayloadEntriesRejectsUnexpected(t *testing.T) {
	entries := validArchiveEntries()
	entries = append(entries, &zip.File{FileHeader: zip.FileHeader{Name: "extra"}})
	if _, err := selectPayloadEntries(entries); err == nil || !strings.Contains(err.Error(), "unexpected ZIP entry") {
		t.Fatalf("expected unexpected-entry refusal, got %v", err)
	}
}

func TestSelectPayloadEntriesRejectsWrongSize(t *testing.T) {
	entries := validArchiveEntries()
	entries[3].UncompressedSize64--
	if _, err := selectPayloadEntries(entries); err == nil || !strings.Contains(err.Error(), "payload size") {
		t.Fatalf("expected payload-size refusal, got %v", err)
	}
}

func TestSelectPayloadEntriesRejectsMissing(t *testing.T) {
	entries := validArchiveEntries()
	entries = entries[:len(entries)-1]
	if _, err := selectPayloadEntries(entries); err == nil || !strings.Contains(err.Error(), "missing ZIP entry") {
		t.Fatalf("expected missing-entry refusal, got %v", err)
	}
}

func TestManifestRejectsDuplicateDevice(t *testing.T) {
	duplicate := append([]partitionSpec(nil), exactSpecimen...)
	duplicate[1].DevicePath = duplicate[0].DevicePath
	if err := validateManifest(duplicate); err == nil || !strings.Contains(err.Error(), "duplicate device") {
		t.Fatalf("expected duplicate-device refusal, got %v", err)
	}
}

func TestManifestRejectsNonCanonicalByNamePath(t *testing.T) {
	changed := append([]partitionSpec(nil), exactSpecimen...)
	changed[0].ByNamePath = byNameRoot + "/../by-name/fastboot"
	if err := validateManifest(changed); err == nil || !strings.Contains(err.Error(), "non-canonical by-name") {
		t.Fatalf("expected by-name refusal, got %v", err)
	}
}

func TestVerifyRecoveryCmdline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cmdline")
	content := "console=ttyAMA0,115200 androidboot.hardware=bigfish androidboot.serialno=0123456789 blkdevparts=" + expectedPartitionLayout + " root=/dev/mmcblk0p17 quiet\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveryCmdline(path); err != nil {
		t.Fatalf("valid recovery cmdline refused: %v", err)
	}
}

func TestVerifyRecoveryCmdlineRejectsWrongLayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cmdline")
	content := "androidboot.hardware=bigfish androidboot.serialno=0123456789 blkdevparts=mmcblk0:1M(fastboot),-(userdata) root=/dev/mmcblk0p17\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveryCmdline(path); err == nil || !strings.Contains(err.Error(), "blkdevparts") {
		t.Fatalf("expected layout refusal, got %v", err)
	}
}

func TestVerifyRecoveryCmdlineRejectsDuplicateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cmdline")
	content := "androidboot.hardware=bigfish androidboot.hardware=bigfish androidboot.serialno=0123456789 blkdevparts=" + expectedPartitionLayout + " root=/dev/mmcblk0p17\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveryCmdline(path); err == nil || !strings.Contains(err.Error(), "androidboot.hardware") {
		t.Fatalf("expected duplicate-key refusal, got %v", err)
	}
}

var _ io.Reader = (*failingReader)(nil)
