package checksum

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrChecksumMismatch = errors.New("SHA-256 checksum mismatch")
	ErrEntryNotFound    = errors.New("target filename not found in checksums file")
)

// FileSHA256 computes the lowercase hex SHA-256 digest of filePath.
func FileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFileSHA256 hashes filePath and compares against expectedHex in constant time.
func VerifyFileSHA256(filePath, expectedHex string) error {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(expected) != 64 {
		return fmt.Errorf("invalid expected SHA-256 length %d (want 64 hex chars)", len(expected))
	}
	actual, err := FileSHA256(filePath)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, actual, expected)
	}
	return nil
}

// VerifyAgainstChecksumsFile parses standard "<64-hex>  <filename>" or "<64-hex> *<filename>" lines
// and validates targetPath against the matching entry in constant time.
func VerifyAgainstChecksumsFile(targetPath, checksumsPath string) error {
	f, err := os.Open(checksumsPath)
	if err != nil {
		return err
	}
	defer f.Close()

	wantBase := filepath.Base(targetPath)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == wantBase {
			return VerifyFileSHA256(targetPath, hash)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s", ErrEntryNotFound, wantBase)
}
