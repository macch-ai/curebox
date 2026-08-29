package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	byNameRoot          = "/dev/block/platform/soc/f9830000.himciv200.MMC/by-name"
	bufferSize          = 1024 * 1024
	resultPath          = "/cache/dinax-cure-final-v13-result.txt"
	expectedPackagePath = "/cache/dinax-cure-final-v13.zip"
)

var resultFile *os.File
var statusFile *os.File

const maxPreviousResultBytes = 1024 * 1024

// partitionSpec is deliberately compiled into the signed verifier. There is no
// environment, command-line, or sidecar-manifest override in production.
type partitionSpec struct {
	Name       string
	ByNamePath string
	DevicePath string
	Size       int64
	SHA256     string
}

type payloadSpec struct {
	EntryName string
	Partition partitionSpec
}

// These are the complete pre-write block hashes acquired from the exact lab
// specimen. system and vendor also match the independently zero-expanded
// factory images byte-for-byte. The remaining entries bind the audit package
// to the captured boot chain and device identity of this one sacrificial box.
var exactSpecimen = []partitionSpec{
	{Name: "fastboot", ByNamePath: byNameRoot + "/fastboot", DevicePath: "/dev/block/mmcblk0p1", Size: 1_048_576, SHA256: "45863e2d5453719b936c1501da5328d8ad32757b87b2303b363980546e4f9295"},
	{Name: "bootargs", ByNamePath: byNameRoot + "/bootargs", DevicePath: "/dev/block/mmcblk0p2", Size: 524_288, SHA256: "73994a621dc9aceb5e2029f9fc3f1f9e723556d1fded70795e852bc42f0c53de"},
	{Name: "bootargsbak", ByNamePath: byNameRoot + "/bootargsbak", DevicePath: "/dev/block/mmcblk0p3", Size: 524_288, SHA256: "73994a621dc9aceb5e2029f9fc3f1f9e723556d1fded70795e852bc42f0c53de"},
	{Name: "recovery", ByNamePath: byNameRoot + "/recovery", DevicePath: "/dev/block/mmcblk0p4", Size: 20_971_520, SHA256: "9cca32f0728e64e29b02677fecf64b85aedf5bb14c5773c4ea7eb54a7d575580"},
	{Name: "deviceinfo", ByNamePath: byNameRoot + "/deviceinfo", DevicePath: "/dev/block/mmcblk0p5", Size: 2_097_152, SHA256: "a9a0affa8744957cafde7235e76d260157a6ba367c5b017f488329d6e8f8b914"},
	{Name: "dtbo", ByNamePath: byNameRoot + "/dtbo", DevicePath: "/dev/block/mmcblk0p9", Size: 2_097_152, SHA256: "74d884acc799c79900e0271799c323c109028f08c2e0a6938edd2b7b190ef2e5"},
	{Name: "recoverybak", ByNamePath: byNameRoot + "/recoverybak", DevicePath: "/dev/block/mmcblk0p13", Size: 20_971_520, SHA256: "58f7bb7dfcbb9dc1bddd17ddb9dd96bbf769d5651c60e5854e071fce2c3cda25"},
	{Name: "boot", ByNamePath: byNameRoot + "/boot", DevicePath: "/dev/block/mmcblk0p14", Size: 62_914_560, SHA256: "cd7e78d773701f50abe6c46e0e577cbb03447712f68abb8c02c265150245b532"},
	{Name: "system", ByNamePath: byNameRoot + "/system", DevicePath: "/dev/block/mmcblk0p17", Size: 1_782_579_200, SHA256: "da683803f2e1037d8f0232b928335dc004dff5a8f73422ac7a84db92a218b917"},
	{Name: "vendor", ByNamePath: byNameRoot + "/vendor", DevicePath: "/dev/block/mmcblk0p19", Size: 419_430_400, SHA256: "9d3e00345d99eb163d488cb317a139ba99e95bc0ccfa449c3f8824c3a62164ef"},
}

var targetPayloads = []payloadSpec{
	{
		EntryName: "vendor.img",
		Partition: partitionSpec{
			Name:       "vendor",
			ByNamePath: byNameRoot + "/vendor",
			DevicePath: "/dev/block/mmcblk0p19",
			Size:       419_430_400,
			SHA256:     "ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6",
		},
	},
	{
		EntryName: "system.img",
		Partition: partitionSpec{
			Name:       "system",
			ByNamePath: byNameRoot + "/system",
			DevicePath: "/dev/block/mmcblk0p17",
			Size:       1_782_579_200,
			SHA256:     "8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194",
		},
	},
}

const expectedPartitionLayout = "mmcblk0:1M(fastboot),512K(bootargs),512K(bootargsbak),20M(recovery),2M(deviceinfo),8M(securestore),8M(baseparam),8M(pqparam),2M(dtbo),10M(logo),10M(logobak),20M(fastplay),20M(recoverybak),60M(boot),20M(misc),20M(trustedcore),1700M(system),796M(cache),400M(vendor),800M(backup),50M(private),-(userdata)"

func main() {
	if len(os.Args) != 4 {
		fatalf("update-binary argument count %d, expected 4", len(os.Args))
	}
	if os.Args[1] != "3" {
		fatalf("updater API %q, expected 3", os.Args[1])
	}
	statusFD, err := strconv.Atoi(os.Args[2])
	if err != nil || statusFD < 0 {
		fatalf("invalid recovery status fd %q", os.Args[2])
	}
	statusFile = os.NewFile(uintptr(statusFD), "recovery-status")
	if statusFile == nil {
		fatalf("cannot bind recovery status fd %d", statusFD)
	}
	if _, err := statusFile.Stat(); err != nil {
		fatalf("recovery status fd %d is not open: %v", statusFD, err)
	}
	if os.Args[3] != expectedPackagePath {
		fatalf("package path %q, expected %q", os.Args[3], expectedPackagePath)
	}
	if runtime.GOOS != "linux" {
		fatalf("unsupported operating system: %s", runtime.GOOS)
	}
	if runtime.GOARCH != "arm" {
		fatalf("unsupported architecture: %s", runtime.GOARCH)
	}
	if os.Geteuid() != 0 {
		fatalf("verifier must run as root in recovery")
	}
	previousResult, err := readExistingResultLog(resultPath)
	if err != nil {
		fatalf("read previous recovery result: %v", err)
	}
	resultFile, err = openResultLog(resultPath)
	if err != nil {
		fatalf("open recovery result: %v", err)
	}
	emit("DINAX_CURE_FINAL_V13 START argv_count=%d euid=%d package=%s", len(os.Args), os.Geteuid(), os.Args[3])
	uiPrint("Dinax exact-preimage final lockdown v13")
	if err := validateManifest(exactSpecimen); err != nil {
		fatalf("compiled manifest invalid: %v", err)
	}
	if err := validatePayloadManifest(targetPayloads); err != nil {
		fatalf("compiled payload manifest invalid: %v", err)
	}
	if err := verifyRecoveryCmdline("/proc/cmdline"); err != nil {
		fatalf("recovery command line mismatch: %v", err)
	}

	emit("DINAX_CURE_FINAL_V13 PREFLIGHT")
	mutableStates := make(map[string]string, len(targetPayloads))
	for _, spec := range exactSpecimen {
		if target, mutable := targetForPartition(spec.Name); mutable {
			actual, err := partitionSHA256(spec)
			if err != nil {
				fatalf("mutable partition %s refused: %v", spec.Name, err)
			}
			state, err := classifyMutableHash(actual, spec.SHA256, target.SHA256, hasExactWriteIntent(previousResult, target))
			if err != nil {
				fatalf("mutable partition %s refused: %v", spec.Name, err)
			}
			mutableStates[spec.Name] = state
			emit("partition=%s bytes=%d sha256=%s state=%s status=PASS", spec.Name, spec.Size, actual, state)
			continue
		}
		if err := verifyPartition(spec); err != nil {
			fatalf("immutable partition %s refused: %v", spec.Name, err)
		}
		emit("partition=%s bytes=%d sha256=%s state=EXACT_IMMUTABLE status=PASS", spec.Name, spec.Size, spec.SHA256)
	}
	emit("PREFLIGHT_RESULT=PASS")
	if err := resultFile.Sync(); err != nil {
		fatalf("sync preflight result: %v", err)
	}
	uiPrint("PREFLIGHT PASS: exact recovery, geometry, and partition preimages match")

	packageFile, payloads, err := openCurePackage(os.Args[3])
	if err != nil {
		fatalf("open signed cure package: %v", err)
	}
	defer packageFile.Close()
	uiPrint("Verifying complete hardened system and vendor payloads before any write")
	for _, target := range targetPayloads {
		if err := verifyPayload(payloads[target.EntryName], target); err != nil {
			fatalf("%s payload refused: %v", target.Partition.Name, err)
		}
		emit("payload=%s bytes=%d sha256=%s status=PASS", target.EntryName, target.Partition.Size, target.Partition.SHA256)
	}
	if err := resultFile.Sync(); err != nil {
		fatalf("sync payload result: %v", err)
	}

	for _, target := range targetPayloads {
		partition := target.Partition
		if mutableStates[partition.Name] == "TARGET" {
			emit("WRITE_SKIP partition=%s reason=EXACT_TARGET", partition.Name)
			uiPrint(fmt.Sprintf("SKIPPING: %s partition already matches hardened target", partition.Name))
			continue
		}
		emit("WRITE_INTENT partition=%s device=%s bytes=%d sha256=%s", partition.Name, partition.DevicePath, partition.Size, partition.SHA256)
		if err := resultFile.Sync(); err != nil {
			fatalf("sync %s write intent: %v", partition.Name, err)
		}
		uiPrint(fmt.Sprintf("WRITING: %s partition; do not remove power", partition.Name))
		if err := writePartitionPayload(payloads[target.EntryName], partition); err != nil {
			fatalf("%s write failed: %v", partition.Name, err)
		}
		emit("WRITE partition=%s bytes=%d sha256=%s status=PASS", partition.Name, partition.Size, partition.SHA256)
		if err := resultFile.Sync(); err != nil {
			fatalf("sync %s write result: %v", partition.Name, err)
		}
		uiPrint(fmt.Sprintf("Verifying complete %s partition read-back", partition.Name))
		if err := verifyPartition(partition); err != nil {
			fatalf("%s read-back refused: %v", partition.Name, err)
		}
		emit("READBACK partition=%s bytes=%d sha256=%s status=PASS", partition.Name, partition.Size, partition.SHA256)
	}
	emit("RESULT=PASS")
	if err := resultFile.Sync(); err != nil {
		fatalf("sync cache result: %v", err)
	}
	if err := resultFile.Close(); err != nil {
		fatalf("close cache result: %v", err)
	}
	resultFile = nil
	uiPrint("FINAL LOCKDOWN PASS: hardened system and vendor written and read back exactly")
	_ = statusFile.Close()
	statusFile = nil
}

func fatalf(format string, args ...any) {
	message := fmt.Sprintf("DINAX_CURE_FINAL_V13 RESULT=REFUSE: "+format, args...)
	fmt.Fprintln(os.Stderr, message)
	uiPrint(message)
	if resultFile != nil {
		fmt.Fprintln(resultFile, message)
		_ = resultFile.Sync()
		_ = resultFile.Close()
		resultFile = nil
	}
	os.Exit(1)
}

func openResultLog(path string) (*os.File, error) {
	created := false
	if info, err := os.Lstat(path); err == nil {
		if err := validateResultInfo(info, "existing"); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("lstat result path: %w", err)
	} else {
		created = true
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("fstat result path: %w", err)
	}
	if err := validateResultInfo(info, "opened"); err != nil {
		_ = file.Close()
		return nil, err
	}
	if created {
		directory, err := os.Open(filepath.Dir(path))
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("open result directory: %w", err)
		}
		if err := directory.Sync(); err != nil {
			_ = directory.Close()
			_ = file.Close()
			return nil, fmt.Errorf("sync result directory: %w", err)
		}
		if err := directory.Close(); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("close result directory: %w", err)
		}
	}
	return file, nil
}

func readExistingResultLog(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("lstat result path: %w", err)
	}
	if err := validateResultInfo(info, "existing"); err != nil {
		return "", err
	}
	if info.Size() > maxPreviousResultBytes {
		return "", fmt.Errorf("existing result is too large: %d bytes", info.Size())
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open existing result no-follow: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("fstat existing result: %w", err)
	}
	if err := validateResultInfo(openedInfo, "opened existing"); err != nil {
		return "", err
	}
	if !os.SameFile(info, openedInfo) {
		return "", errors.New("existing result changed while opening")
	}
	content, err := io.ReadAll(io.LimitReader(file, maxPreviousResultBytes+1))
	if err != nil {
		return "", fmt.Errorf("read existing result: %w", err)
	}
	if len(content) > maxPreviousResultBytes {
		return "", errors.New("existing result exceeded size limit while reading")
	}
	return string(content), nil
}

func validateResultInfo(info os.FileInfo, label string) error {
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s result path is not a direct regular file", label)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) || stat.Nlink != 1 || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("%s result metadata refused: mode=%04o", label, info.Mode().Perm())
	}
	return nil
}

func targetForPartition(name string) (partitionSpec, bool) {
	for _, target := range targetPayloads {
		if target.Partition.Name == name {
			return target.Partition, true
		}
	}
	return partitionSpec{}, false
}

func classifyMutableHash(actual, source, target string, repairAuthorized bool) (string, error) {
	switch actual {
	case source:
		return "SOURCE", nil
	case target:
		return "TARGET", nil
	default:
		if repairAuthorized {
			return "JOURNALED_REPAIR", nil
		}
		return "", fmt.Errorf("sha256=%s is neither source nor target and has no exact prior write intent", actual)
	}
}

func hasExactWriteIntent(previous string, target partitionSpec) bool {
	wanted := fmt.Sprintf("WRITE_INTENT partition=%s device=%s bytes=%d sha256=%s", target.Name, target.DevicePath, target.Size, target.SHA256)
	for _, line := range strings.Split(previous, "\n") {
		if line == wanted {
			return true
		}
	}
	return false
}

func openCurePackage(path string) (*os.File, map[string]*zip.File, error) {
	packageFile, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open no-follow: %w", err)
	}
	refuse := func(format string, args ...any) (*os.File, map[string]*zip.File, error) {
		_ = packageFile.Close()
		return nil, nil, fmt.Errorf(format, args...)
	}
	info, err := packageFile.Stat()
	if err != nil {
		return refuse("fstat: %v", err)
	}
	if !info.Mode().IsRegular() {
		return refuse("package is not a regular file")
	}
	if info.Mode().Perm() != 0o400 {
		return refuse("package mode %04o, expected 0400", info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return refuse("package stat type unavailable")
	}
	if stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		return refuse("package ownership/link count uid=%d gid=%d nlink=%d, expected 0/0/1", stat.Uid, stat.Gid, stat.Nlink)
	}
	if info.Size() <= 0 {
		return refuse("package is empty")
	}

	reader, err := zip.NewReader(packageFile, info.Size())
	if err != nil {
		return refuse("parse ZIP: %v", err)
	}
	payloads, err := selectPayloadEntries(reader.File)
	if err != nil {
		return refuse("ZIP shape refused: %v", err)
	}
	return packageFile, payloads, nil
}

func selectPayloadEntries(entries []*zip.File) (map[string]*zip.File, error) {
	required := map[string]bool{
		"META-INF/com/android/metadata":             false,
		"META-INF/com/google/android/update-binary": false,
		"META-INF/com/android/otacert":              false,
	}
	for _, target := range targetPayloads {
		required[target.EntryName] = false
	}
	payloads := make(map[string]*zip.File, len(targetPayloads))
	for _, entry := range entries {
		seen, allowed := required[entry.Name]
		if !allowed {
			return nil, fmt.Errorf("unexpected ZIP entry %q", entry.Name)
		}
		if seen {
			return nil, fmt.Errorf("duplicate ZIP entry %q", entry.Name)
		}
		if entry.FileInfo().IsDir() || filepath.Clean(entry.Name) != entry.Name {
			return nil, fmt.Errorf("unsafe ZIP entry %q", entry.Name)
		}
		required[entry.Name] = true
		for _, target := range targetPayloads {
			if entry.Name != target.EntryName {
				continue
			}
			if entry.UncompressedSize64 != uint64(target.Partition.Size) {
				return nil, fmt.Errorf("%s payload size %d, expected %d", target.Partition.Name, entry.UncompressedSize64, target.Partition.Size)
			}
			if entry.Method != zip.Deflate && entry.Method != zip.Store {
				return nil, fmt.Errorf("%s payload compression method %d is unsupported", target.Partition.Name, entry.Method)
			}
			payloads[target.EntryName] = entry
		}
	}
	for name, seen := range required {
		if !seen {
			return nil, fmt.Errorf("missing ZIP entry %q", name)
		}
	}
	if len(payloads) != len(targetPayloads) {
		return nil, fmt.Errorf("payload count %d, expected %d", len(payloads), len(targetPayloads))
	}
	return payloads, nil
}

func verifyPayload(entry *zip.File, target payloadSpec) error {
	if entry == nil {
		return fmt.Errorf("missing ZIP entry %q", target.EntryName)
	}
	reader, err := entry.Open()
	if err != nil {
		return fmt.Errorf("open ZIP entry: %w", err)
	}
	if err := hashExactReader(reader, target.Partition.Size, target.Partition.SHA256); err != nil {
		_ = reader.Close()
		return err
	}
	if err := reader.Close(); err != nil {
		return fmt.Errorf("close ZIP entry: %w", err)
	}
	return nil
}

func writePartitionPayload(entry *zip.File, partition partitionSpec) error {
	resolved, err := filepath.EvalSymlinks(partition.ByNamePath)
	if err != nil {
		return fmt.Errorf("resolve %s by-name link: %w", partition.Name, err)
	}
	if resolved != partition.DevicePath {
		return fmt.Errorf("%s by-name link resolved to %q, expected %q", partition.Name, resolved, partition.DevicePath)
	}
	deviceInfo, err := os.Lstat(partition.DevicePath)
	if err != nil {
		return fmt.Errorf("lstat %s device: %w", partition.Name, err)
	}
	if deviceInfo.Mode()&os.ModeSymlink != 0 || deviceInfo.Mode()&os.ModeDevice == 0 || deviceInfo.Mode()&os.ModeCharDevice != 0 {
		return fmt.Errorf("%s path is not a direct block device", partition.Name)
	}

	device, err := os.OpenFile(partition.DevicePath, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open %s read-write no-follow: %w", partition.Name, err)
	}
	defer device.Close()
	openedInfo, err := device.Stat()
	if err != nil {
		return fmt.Errorf("fstat %s device: %w", partition.Name, err)
	}
	if openedInfo.Mode()&os.ModeDevice == 0 || openedInfo.Mode()&os.ModeCharDevice != 0 {
		return fmt.Errorf("opened %s descriptor is not a block device", partition.Name)
	}
	sizeBefore, err := blockDeviceSize(device)
	if err != nil {
		return fmt.Errorf("BLKGETSIZE64 before write: %w", err)
	}
	if sizeBefore != uint64(partition.Size) {
		return fmt.Errorf("%s block size %d, expected %d", partition.Name, sizeBefore, partition.Size)
	}
	if _, err := device.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek %s to start: %w", partition.Name, err)
	}

	payload, err := entry.Open()
	if err != nil {
		return fmt.Errorf("reopen %s payload: %w", partition.Name, err)
	}
	defer payload.Close()
	hash := sha256.New()
	buffer := make([]byte, bufferSize)
	count, err := io.CopyBuffer(io.MultiWriter(device, hash), io.LimitReader(payload, partition.Size+1), buffer)
	if err != nil {
		return fmt.Errorf("stream %s write: %w", partition.Name, err)
	}
	if count != partition.Size {
		return fmt.Errorf("%s payload length %d, expected %d", partition.Name, count, partition.Size)
	}
	actual := hash.Sum(nil)
	expected, _ := hex.DecodeString(partition.SHA256)
	if !equalBytes(actual, expected) {
		return fmt.Errorf("written %s stream SHA-256 %x, expected %s", partition.Name, actual, partition.SHA256)
	}
	if err := payload.Close(); err != nil {
		return fmt.Errorf("close %s payload after write: %w", partition.Name, err)
	}
	if err := device.Sync(); err != nil {
		return fmt.Errorf("fsync %s device: %w", partition.Name, err)
	}
	sizeAfter, err := blockDeviceSize(device)
	if err != nil {
		return fmt.Errorf("BLKGETSIZE64 after write: %w", err)
	}
	if sizeAfter != sizeBefore {
		return fmt.Errorf("%s block size changed during write: %d -> %d", partition.Name, sizeBefore, sizeAfter)
	}
	resolvedAfter, err := filepath.EvalSymlinks(partition.ByNamePath)
	if err != nil {
		return fmt.Errorf("resolve %s by-name link after write: %w", partition.Name, err)
	}
	if resolvedAfter != partition.DevicePath {
		return fmt.Errorf("%s by-name link changed during write to %q", partition.Name, resolvedAfter)
	}
	return nil
}

func uiPrint(message string) {
	if statusFile == nil {
		return
	}
	message = strings.NewReplacer("\r", " ", "\n", " ").Replace(message)
	_, _ = fmt.Fprintf(statusFile, "ui_print %s\nui_print\n", message)
}

func emit(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	fmt.Println(message)
	if _, err := fmt.Fprintln(resultFile, message); err != nil {
		fatalf("write cache result: %v", err)
	}
}

func validateManifest(specs []partitionSpec) error {
	if len(specs) == 0 {
		return errors.New("empty manifest")
	}
	seenNames := make(map[string]struct{}, len(specs))
	seenLinks := make(map[string]struct{}, len(specs))
	seenDevices := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		if spec.Name == "" || strings.ContainsAny(spec.Name, " /\t\r\n") {
			return fmt.Errorf("unsafe name %q", spec.Name)
		}
		if _, exists := seenNames[spec.Name]; exists {
			return fmt.Errorf("duplicate name %q", spec.Name)
		}
		seenNames[spec.Name] = struct{}{}
		if filepath.Clean(spec.ByNamePath) != spec.ByNamePath || filepath.Dir(spec.ByNamePath) != byNameRoot || filepath.Base(spec.ByNamePath) != spec.Name {
			return fmt.Errorf("non-canonical by-name path for %s", spec.Name)
		}
		if _, exists := seenLinks[spec.ByNamePath]; exists {
			return fmt.Errorf("duplicate by-name path %q", spec.ByNamePath)
		}
		seenLinks[spec.ByNamePath] = struct{}{}
		if !strings.HasPrefix(spec.DevicePath, "/dev/block/mmcblk0p") || filepath.Clean(spec.DevicePath) != spec.DevicePath {
			return fmt.Errorf("non-canonical device path for %s", spec.Name)
		}
		if _, exists := seenDevices[spec.DevicePath]; exists {
			return fmt.Errorf("duplicate device path %q", spec.DevicePath)
		}
		seenDevices[spec.DevicePath] = struct{}{}
		if spec.Size <= 0 || spec.Size%512 != 0 {
			return fmt.Errorf("invalid byte size for %s", spec.Name)
		}
		decoded, err := hex.DecodeString(spec.SHA256)
		if err != nil || len(decoded) != sha256.Size || spec.SHA256 != strings.ToLower(spec.SHA256) {
			return fmt.Errorf("invalid SHA-256 for %s", spec.Name)
		}
	}
	return nil
}

func validatePayloadManifest(payloads []payloadSpec) error {
	if len(payloads) != 2 {
		return fmt.Errorf("payload count %d, expected 2", len(payloads))
	}
	expectedOrder := []string{"vendor", "system"}
	seenEntries := make(map[string]struct{}, len(payloads))
	partitions := make([]partitionSpec, 0, len(payloads))
	for index, payload := range payloads {
		if payload.Partition.Name != expectedOrder[index] {
			return fmt.Errorf("payload %d partition %q, expected %q", index, payload.Partition.Name, expectedOrder[index])
		}
		expectedEntry := payload.Partition.Name + ".img"
		if payload.EntryName != expectedEntry || filepath.Base(payload.EntryName) != payload.EntryName {
			return fmt.Errorf("unsafe payload entry %q for %s", payload.EntryName, payload.Partition.Name)
		}
		if _, exists := seenEntries[payload.EntryName]; exists {
			return fmt.Errorf("duplicate payload entry %q", payload.EntryName)
		}
		seenEntries[payload.EntryName] = struct{}{}
		partitions = append(partitions, payload.Partition)
	}
	return validateManifest(partitions)
}

func verifyRecoveryCmdline(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	values := make(map[string][]string)
	for _, field := range fields {
		key, value, found := strings.Cut(field, "=")
		if !found || key == "" {
			continue
		}
		values[key] = append(values[key], value)
	}
	required := map[string]string{
		"androidboot.hardware": "bigfish",
		"androidboot.serialno": "0123456789",
		"blkdevparts":          expectedPartitionLayout,
		"root":                 "/dev/mmcblk0p17",
	}
	keys := make([]string, 0, len(required))
	for key := range required {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		got := values[key]
		if len(got) != 1 || got[0] != required[key] {
			return fmt.Errorf("%s: expected one exact value %q, got %q", key, required[key], got)
		}
	}
	return nil
}

func verifyPartition(spec partitionSpec) error {
	actual, err := partitionSHA256(spec)
	if err != nil {
		return err
	}
	if actual != spec.SHA256 {
		return fmt.Errorf("SHA-256 %s, expected %s", actual, spec.SHA256)
	}
	return nil
}

func partitionSHA256(spec partitionSpec) (string, error) {
	linkInfo, err := os.Lstat(spec.ByNamePath)
	if err != nil {
		return "", fmt.Errorf("lstat by-name link: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("by-name path is not a symlink")
	}
	resolved, err := filepath.EvalSymlinks(spec.ByNamePath)
	if err != nil {
		return "", fmt.Errorf("resolve by-name link: %w", err)
	}
	if resolved != spec.DevicePath {
		return "", fmt.Errorf("by-name link resolved to %q, expected %q", resolved, spec.DevicePath)
	}
	deviceInfo, err := os.Lstat(spec.DevicePath)
	if err != nil {
		return "", fmt.Errorf("lstat device: %w", err)
	}
	if deviceInfo.Mode()&os.ModeSymlink != 0 || deviceInfo.Mode()&os.ModeDevice == 0 || deviceInfo.Mode()&os.ModeCharDevice != 0 {
		return "", errors.New("resolved path is not a direct block device")
	}

	device, err := os.Open(spec.DevicePath)
	if err != nil {
		return "", fmt.Errorf("open read-only: %w", err)
	}
	defer device.Close()

	openedInfo, err := device.Stat()
	if err != nil {
		return "", fmt.Errorf("fstat device: %w", err)
	}
	if openedInfo.Mode()&os.ModeDevice == 0 || openedInfo.Mode()&os.ModeCharDevice != 0 {
		return "", errors.New("opened descriptor is not a block device")
	}
	sizeBefore, err := blockDeviceSize(device)
	if err != nil {
		return "", fmt.Errorf("BLKGETSIZE64 before hash: %w", err)
	}
	if sizeBefore != uint64(spec.Size) {
		return "", fmt.Errorf("block size %d, expected %d", sizeBefore, spec.Size)
	}
	if _, err := device.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("seek to start: %w", err)
	}
	actual, err := hashSizedReader(device, spec.Size)
	if err != nil {
		return "", err
	}
	sizeAfter, err := blockDeviceSize(device)
	if err != nil {
		return "", fmt.Errorf("BLKGETSIZE64 after hash: %w", err)
	}
	if sizeAfter != sizeBefore {
		return "", fmt.Errorf("block size changed during hash: %d -> %d", sizeBefore, sizeAfter)
	}
	resolvedAfter, err := filepath.EvalSymlinks(spec.ByNamePath)
	if err != nil {
		return "", fmt.Errorf("resolve by-name link after hash: %w", err)
	}
	if resolvedAfter != spec.DevicePath {
		return "", fmt.Errorf("by-name link changed during hash to %q", resolvedAfter)
	}
	return actual, nil
}

func hashExactReader(reader io.Reader, expectedSize int64, expectedHex string) error {
	if expectedSize <= 0 {
		return errors.New("expected size must be positive")
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != sha256.Size {
		return errors.New("invalid expected SHA-256")
	}
	actualHex, err := hashSizedReader(reader, expectedSize)
	if err != nil {
		return err
	}
	actual, _ := hex.DecodeString(actualHex)
	if !equalBytes(actual, expected) {
		return fmt.Errorf("SHA-256 %s, expected %s", actualHex, expectedHex)
	}
	return nil
}

func hashSizedReader(reader io.Reader, expectedSize int64) (string, error) {
	if expectedSize <= 0 {
		return "", errors.New("expected size must be positive")
	}
	hash := sha256.New()
	buffer := make([]byte, bufferSize)
	count, err := io.CopyBuffer(hash, io.LimitReader(reader, expectedSize+1), buffer)
	if err != nil {
		return "", fmt.Errorf("stream read: %w", err)
	}
	if count != expectedSize {
		return "", fmt.Errorf("stream length %d, expected %d", count, expectedSize)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var different byte
	for index := range left {
		different |= left[index] ^ right[index]
	}
	return different == 0
}
