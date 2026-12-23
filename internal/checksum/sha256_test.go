package checksum

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFileAndChecksumsFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "tool.bin")
	if err := os.WriteFile(target, []byte("lustresense-secopt"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := FileSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFileSHA256(target, sum); err != nil {
		t.Fatalf("expected valid hash, got %v", err)
	}
	badSum := "0000000000000000000000000000000000000000000000000000000000000000"
	if err := VerifyFileSHA256(target, badSum); err == nil {
		t.Errorf("expected mismatch error")
	}

	csFile := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(csFile, []byte(sum+"  tool.bin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgainstChecksumsFile(target, csFile); err != nil {
		t.Fatalf("VerifyAgainstChecksumsFile failed: %v", err)
	}
	missingTarget := filepath.Join(dir, "missing.bin")
	if err := os.WriteFile(missingTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgainstChecksumsFile(missingTarget, csFile); err == nil {
		t.Errorf("expected missing entry error")
	}
}
