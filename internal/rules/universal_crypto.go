// Portions of the rule identifiers (LegacyAlias) and rule definitions in this file
// (CRY-001 through CRY-012) are adapted from Anthropic's security-guidance plugin.
// Source: https://github.com/anthropics/claude-plugins-official
// File: plugins/security-guidance/hooks/crypto_patterns.py
// Copyright 2026 Anthropic, PBC. Licensed under the Apache License, Version 2.0.
// Modifications: reimplemented in Go using RE2 two-stage matchers; no Python code
// copied verbatim. See docs/license-audit.md for rule-by-rule classification.

package rules

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reTimingVarCmp      = regexp.MustCompile(`(?i)\b(?:sig|signature|hmac|mac|digest|token|secret|hash)\w*\s*(?:===?|!==?)\s*\w+|\w+\s*(?:===?|!==?)\s*(?:sig|signature|hmac|mac|digest|token|secret|hash)\w*|\bbytes\.Equal\s*\([^)]*(?:sig|signature|hmac|mac|digest|token|secret|hash)`)
	reWeakRand          = regexp.MustCompile(`\bMath\.random\s*\(|\brandom\.(?:choice|randint|random|getrandbits)\s*\(|\bnew\s+Random\s*\(|\bjava\.util\.Random\b|\b(?:mt_)?rand\s*\(|\brand\.(?:Intn|Int|Float64|Read)\s*\(`)
	reSecretIdent       = regexp.MustCompile(`(?i)\b(?:token|secret|key|nonce|iv|salt|password|session|otp|csrf)\b`)
	reBrokenCipher      = regexp.MustCompile(`(?i)\b(?:des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher|DES|3DES|TripleDES|RC2|RC4|ARC4|Blowfish)\b`)
	reCryptoContext     = regexp.MustCompile(`(?i)(?:NewCipher|createCipher|Cipher\.getInstance|CryptoJS\.|DESede|algorithm\s*[:=]|cipher\s*[:=])`)
	reFixedNonce        = regexp.MustCompile(`(?i)\b(?:iv|nonce)\b\s*[:=]\s*(?:Buffer\.alloc\(\s*\d+\s*\)|b"\\x00"|["'][A-Za-z0-9+/=_-]{8,32}["']|make\(\[\]byte,\s*\d+\s*\))`)
	reHashAsMac         = regexp.MustCompile(`(?i)\b(?:sha256|sha512|sha1|md5|hashlib\.sha256|hashlib\.md5|createHash\(["'](?:sha256|sha512|md5|sha1)["']\)\.(?:update)?)\s*\([^)]*(?:secret|key|hmac_key)\s*\+`)
	reJWTNoVerify       = regexp.MustCompile(`(?i)\bjwt\.decode\s*\([^)]*verify\s*=\s*False|verify_signature["']?\s*[:=]\s*False|"alg"\s*:\s*"none"|algorithms\s*[:=]\s*\[\s*["']none["']\s*\]|\bjwt\.ParseUnverified\s*\(`)
	reFallbackSecret    = regexp.MustCompile(`(?i)(?:process\.env\.\w*(?:SECRET|JWT|KEY|TOKEN)\w*\s*\|\|\s*["'][^"']+["']|os\.environ\.get\(\s*["']\w*(?:SECRET|JWT|KEY|TOKEN)\w*["']\s*,\s*["'][^"']+["']|os\.Getenv\(\s*["']\w*(?:SECRET|JWT|KEY|TOKEN)\w*["'])`)
	reServerNoVerify    = regexp.MustCompile(`VerifyPeerCertificate\s*:\s*func\([^)]*\)\s*error\s*\{\s*return\s+nil|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|ServerCertificateCustomValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true`)
	reWeakPassHash      = regexp.MustCompile(`(?i)\b(?:md5|sha1|sha256|sha512|hashlib\.(?:md5|sha1|sha256|sha512))\s*\([^;\n]*(?:password|passwd|pwd)\b|createHash\(["'](?:md5|sha1|sha256|sha512)["']\)[^;\n]*(?:password|passwd|pwd)\b`)
	reKeyInCode         = regexp.MustCompile(`(?i)\b(?:hmac\.New|aes\.NewCipher|jwt\.sign|createHmac|Fernet)\s*\([^)\n]*(?:\[\]byte\(["'][^"']{4,}["']\)|Buffer\.from\(["'][^"']{4,}["']\)|b["'][^"']{4,}["'])`)
	reWeakRSAKey        = regexp.MustCompile(`(?i)(?:rsa\.GenerateKey\s*\([^,]+,\s*(\d+)|modulusLength\s*:\s*(\d+)|key_size\s*=\s*(\d+)|RSA\.Create\s*\(\s*(\d+)\s*\))`)
	reOldTLS            = regexp.MustCompile(`\b(?:VersionTLS10|VersionTLS11|SSLv3|TLSv1_1|PROTOCOL_TLSv1|PROTOCOL_SSLv3)\b|minVersion\s*[:=]\s*["'](?:TLSv1|TLSv1\.0|TLSv1\.1|SSLv3)["']`)
	rePBKDF2Iter        = regexp.MustCompile(`(?i)(?:pbkdf2(?:Sync)?|PBKDF2HMAC)[^;\n]*?iterations\s*[:=]\s*(\d+)|pbkdf2Sync\([^,]+,[^,]+,\s*(\d+)`)
	reBcryptCost        = regexp.MustCompile(`(?i)bcrypt\.(?:GenerateFromPassword|hash|hashSync)\([^,]+,\s*(\d+)`)
	reTokenFromDBOnly   = regexp.MustCompile(`(?i)(?:sign|token|hmac|secret)[^;\n]*(?:record\.get\(["'](?:salt|email|id)["']\)|user\.(?:salt|email|id))`)
	reGoTokenConst      = regexp.MustCompile(`\btoken\.[A-Z][A-Z0-9_]*\b`)
)

func universalCryptoRules() []Rule {
	return []Rule{
		// CRY-001
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-001", LegacyAlias: "timing_unsafe_compare", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Non-constant-time secret/MAC comparison", Description: "Comparing signatures, digests, HMACs, or tokens with ==/===/bytes.Equal leaks timing information.",
				Remediation: "Use subtle.ConstantTimeCompare, crypto.timingSafeEqual, hmac.compare_digest, or hash_equals.", CWE: "CWE-208",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				if file.Language == model.LangInfra {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reTimingVarCmp.MatchString(line) {
						if reGoTokenConst.MatchString(line) {
							continue
						}
						if strings.Contains(line, "== \"\"") || strings.Contains(line, "!= \"\"") || strings.Contains(line, "== nil") || strings.Contains(line, "!= nil") || strings.Contains(line, "== null") || strings.Contains(line, "=== undefined") || strings.Contains(line, "== ''") || strings.Contains(line, "!= ''") || strings.Contains(line, "=== \"\"") || strings.Contains(line, "!== \"\"") || strings.Contains(line, "len(") {
							continue
						}
						if strings.Contains(line, "ConstantTimeCompare") || strings.Contains(line, "timingSafeEqual") || strings.Contains(line, "compare_digest") || strings.Contains(line, "hash_equals") {
							continue
						}
						out = append(out, makeFinding(cryptoMeta("CRY-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-002
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-002", LegacyAlias: "weak_random_secret", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Weak PRNG used in security context", Description: "Non-cryptographic random generator used near secret/token/key/nonce/OTP logic.",
				Remediation: "Use crypto/rand, crypto.randomBytes, secrets module, SecureRandom, or OsRng.", CWE: "CWE-338",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if !reWeakRand.MatchString(line) {
						continue
					}
					win := SurroundingWindow(lines, i, 2, 0)
					if reSecretIdent.MatchString(win) {
						// Ignore crypto/rand.Read!
						if strings.Contains(line, "crypto/rand") || (strings.Contains(line, "rand.Read") && strings.Contains(string(file.Content), "\"crypto/rand\"")) {
							continue
						}
						out = append(out, makeFinding(cryptoMeta("CRY-002"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-003
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-003", LegacyAlias: "broken_cipher", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Broken/legacy cipher algorithm", Description: "DES, 3DES, RC2, RC4, ARC4, or Blowfish used in cryptographic code.",
				Remediation: "Migrate to AES-256-GCM or ChaCha20-Poly1305.", CWE: "CWE-327",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				if file.Language == model.LangInfra {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) || isRuleMetaOrRegexLine(line) {
						continue
					}
					if reBrokenCipher.MatchString(line) && reCryptoContext.MatchString(line) {
						out = append(out, makeFinding(cryptoMeta("CRY-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-004
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-004", LegacyAlias: "fixed_nonce", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "Fixed or zero-filled IV/nonce", Description: "Reusing a static or zeroed IV/nonce catastrophically breaks AES-GCM/CTR/CBC/ChaCha20 confidentiality.",
				Remediation: "Generate a fresh random IV/nonce per encryption using a CSPRNG.", CWE: "CWE-329",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					lower := strings.ToLower(line)
					if strings.Contains(lower, "http-equiv") || strings.Contains(lower, "<meta") {
						continue
					}
					if reFixedNonce.MatchString(line) {
						// For Go make([]byte, N), verify rand.Read isn't called right after.
						if strings.Contains(line, "make([]byte") {
							after := CallWindow(lines, i, 3)
							if strings.Contains(after, "rand.Read") || strings.Contains(after, "io.ReadFull") {
								continue
							}
						}
						out = append(out, makeFinding(cryptoMeta("CRY-004"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-005
		simpleRegexRule(model.RuleMeta{
			ID: "CRY-005", LegacyAlias: "hash_as_mac", Category: "crypto",
			Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
			Title: "Home-grown hash(secret + msg) instead of HMAC", Description: "Concatenating secret + message into a raw hash is vulnerable to length-extension attacks.",
			Remediation: "Use proper HMAC (hmac.New, crypto.createHmac, hmac.new).", CWE: "CWE-328",
		}, reHashAsMac),
		// CRY-006
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-006", LegacyAlias: "jwt_not_verified", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "JWT signature verification bypassed", Description: "JWT decoded without signature verification or allowing alg=none permits token forgery.",
				Remediation: "Always verify JWT signatures using an explicit algorithm allowlist.", CWE: "CWE-347",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJWTNoVerify.MatchString(line) {
						out = append(out, makeFinding(cryptoMeta("CRY-006"), file, i+1, line, ""))
					} else if file.Language == model.LangJSTS && strings.Contains(line, "jwt.decode(") && !strings.Contains(string(file.Content), "jwt.verify(") {
						out = append(out, makeFinding(cryptoMeta("CRY-006"), file, i+1, line, "jwt.decode() used without jwt.verify() in JS/TS file."))
					}
				}
				return out
			},
		},
		// CRY-007
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-007", LegacyAlias: "fallback_verification_key", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "Hardcoded fallback signing/encryption secret", Description: "Falling back to a static secret string when an env var is unset permits forged tokens in production.",
				Remediation: "Fail fast at startup if the required secret env var is missing.", CWE: "CWE-798",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if !reFallbackSecret.MatchString(line) {
						continue
					}
					if strings.Contains(line, "os.Getenv(") {
						after := CallWindow(lines, i, 3)
						if !strings.Contains(after, "== \"\"") || (!strings.Contains(after, " = \"") && !strings.Contains(after, "= \"")) {
							continue
						}
					}
					out = append(out, makeFinding(cryptoMeta("CRY-007"), file, i+1, RedactSecret(line, nil), ""))
				}
				return out
			},
		},
		// CRY-008
		simpleRegexRule(model.RuleMeta{
			ID: "CRY-008", LegacyAlias: "server_not_verified", Category: "crypto",
			Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
			Title: "Custom TLS/X509 verifier bypasses certificate check", Description: "Custom certificate verification callback unconditionally succeeds without validating peer identity.",
			Remediation: "Remove trust-all callbacks and validate against proper system or pinned CA roots.", CWE: "CWE-295",
		}, reServerNoVerify),
		// CRY-009
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-009", LegacyAlias: "weak_password_hash", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Fast single-pass hash used for password", Description: "MD5/SHA1/SHA256/SHA512 are too fast for password storage and vulnerable to GPU brute force.",
				Remediation: "Use Argon2id, scrypt, bcrypt (cost >= 10), or PBKDF2 with high iterations.", CWE: "CWE-916",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reWeakPassHash.MatchString(line) && !strings.Contains(strings.ToLower(line), "hmac") && !strings.Contains(strings.ToLower(line), "pbkdf2") {
						out = append(out, makeFinding(cryptoMeta("CRY-009"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-010
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-010", LegacyAlias: "key_in_code", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "Hardcoded cryptographic key literal", Description: "Static literal key/secret passed directly into a cryptographic primitive.",
				Remediation: "Load cryptographic keys from environment variables or a secret manager.", CWE: "CWE-321",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reKeyInCode.MatchString(line) {
						out = append(out, makeFinding(cryptoMeta("CRY-010"), file, i+1, RedactSecret(line, nil), ""))
					}
				}
				return out
			},
		},
		// CRY-011
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-011", LegacyAlias: "weak_key_size", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium,
				Title: "Weak asymmetric key size (< 2048 bits)", Description: "RSA keys smaller than 2048 bits are insecure against modern factoring attacks.",
				Remediation: "Generate RSA keys of at least 2048 bits (or use Ed25519 / ECDSA P-256).", CWE: "CWE-326",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if m := reWeakRSAKey.FindStringSubmatch(line); len(m) > 0 {
						for _, g := range m[1:] {
							if g == "" {
								continue
							}
							if bits, err := strconv.Atoi(g); err == nil && bits > 0 && bits < 2048 {
								out = append(out, makeFinding(cryptoMeta("CRY-011"), file, i+1, line, ""))
								break
							}
						}
					}
				}
				return out
			},
		},
		// CRY-012
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-012", LegacyAlias: "old_tls_version", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium,
				Title: "Deprecated TLS/SSL version permitted", Description: "SSLv3, TLS 1.0, and TLS 1.1 are deprecated and vulnerable to downgrade attacks.",
				Remediation: "Enforce TLS 1.2 or TLS 1.3 minimum.", CWE: "CWE-327",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) || isRuleMetaOrRegexLine(line) || strings.Contains(line, `Sel.Name == "`) {
						continue
					}
					if reOldTLS.MatchString(line) {
						out = append(out, makeFinding(cryptoMeta("CRY-012"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// CRY-013
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-013", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium,
				Title: "Weak KDF iteration/cost factor", Description: "PBKDF2 iterations < 10000 or bcrypt cost < 10 makes offline password cracking cheap.",
				Remediation: "Increase PBKDF2 iterations (>= 100000 recommended) or bcrypt cost (>= 10-12).", CWE: "CWE-916",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if m := rePBKDF2Iter.FindStringSubmatch(line); len(m) > 0 {
						for _, g := range m[1:] {
							if n, err := strconv.Atoi(g); err == nil && n > 0 && n < 10000 {
								out = append(out, makeFinding(cryptoMeta("CRY-013"), file, i+1, line, ""))
								break
							}
						}
					}
					if m := reBcryptCost.FindStringSubmatch(line); len(m) > 1 {
						if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n < 10 {
							out = append(out, makeFinding(cryptoMeta("CRY-013"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// CRY-014
		lineRule{
			meta: model.RuleMeta{
				ID: "CRY-014", Category: "crypto",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Token signing key derived only from DB column without server pepper", Description: "Deriving signing keys purely from DB values (salt/email/id) allows forging tokens if the DB is read.",
				Remediation: "Mix an external server secret/env pepper (e.g. TOKEN_SECRET) via HMAC.", CWE: "CWE-321",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reTokenFromDBOnly.MatchString(line) {
						win := SurroundingWindow(lines, i, 2, 2)
						if !strings.Contains(strings.ToLower(win), "env") && !strings.Contains(strings.ToLower(win), "pepper") && !strings.Contains(strings.ToLower(win), "token_secret") {
							out = append(out, makeFinding(cryptoMeta("CRY-014"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
	}
}

var cryptoMetaCache = map[string]model.RuleMeta{
	"CRY-001": {ID: "CRY-001", LegacyAlias: "timing_unsafe_compare", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Non-constant-time secret/MAC comparison", Description: "Comparing signatures, digests, HMACs, or tokens with ==/===/bytes.Equal leaks timing information.", Remediation: "Use subtle.ConstantTimeCompare, crypto.timingSafeEqual, hmac.compare_digest, or hash_equals.", CWE: "CWE-208"},
	"CRY-002": {ID: "CRY-002", LegacyAlias: "weak_random_secret", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Weak PRNG used in security context", Description: "Non-cryptographic random generator used near secret/token/key/nonce/OTP logic.", Remediation: "Use crypto/rand, crypto.randomBytes, secrets module, SecureRandom, or OsRng.", CWE: "CWE-338"},
	"CRY-003": {ID: "CRY-003", LegacyAlias: "broken_cipher", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Broken/legacy cipher algorithm", Description: "DES, 3DES, RC2, RC4, ARC4, or Blowfish used in cryptographic code.", Remediation: "Migrate to AES-256-GCM or ChaCha20-Poly1305.", CWE: "CWE-327"},
	"CRY-004": {ID: "CRY-004", LegacyAlias: "fixed_nonce", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Fixed or zero-filled IV/nonce", Description: "Reusing a static or zeroed IV/nonce catastrophically breaks AES-GCM/CTR/CBC/ChaCha20 confidentiality.", Remediation: "Generate a fresh random IV/nonce per encryption using a CSPRNG.", CWE: "CWE-329"},
	"CRY-006": {ID: "CRY-006", LegacyAlias: "jwt_not_verified", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "JWT signature verification bypassed", Description: "JWT decoded without signature verification or allowing alg=none permits token forgery.", Remediation: "Always verify JWT signatures using an explicit algorithm allowlist.", CWE: "CWE-347"},
	"CRY-007": {ID: "CRY-007", LegacyAlias: "fallback_verification_key", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Hardcoded fallback signing/encryption secret", Description: "Falling back to a static secret string when an env var is unset permits forged tokens in production.", Remediation: "Fail fast at startup if the required secret env var is missing.", CWE: "CWE-798"},
	"CRY-009": {ID: "CRY-009", LegacyAlias: "weak_password_hash", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Fast single-pass hash used for password", Description: "MD5/SHA1/SHA256/SHA512 are too fast for password storage and vulnerable to GPU brute force.", Remediation: "Use Argon2id, scrypt, bcrypt (cost >= 10), or PBKDF2 with high iterations.", CWE: "CWE-916"},
	"CRY-010": {ID: "CRY-010", LegacyAlias: "key_in_code", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Hardcoded cryptographic key literal", Description: "Static literal key/secret passed directly into a cryptographic primitive.", Remediation: "Load cryptographic keys from environment variables or a secret manager.", CWE: "CWE-321"},
	"CRY-011": {ID: "CRY-011", LegacyAlias: "weak_key_size", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Weak asymmetric key size (< 2048 bits)", Description: "RSA keys smaller than 2048 bits are insecure against modern factoring attacks.", Remediation: "Generate RSA keys of at least 2048 bits (or use Ed25519 / ECDSA P-256).", CWE: "CWE-326"},
	"CRY-012": {ID: "CRY-012", LegacyAlias: "old_tls_version", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Deprecated TLS/SSL version permitted", Description: "SSLv3, TLS 1.0, and TLS 1.1 are deprecated and vulnerable to downgrade attacks.", Remediation: "Enforce TLS 1.2 or TLS 1.3 minimum.", CWE: "CWE-327"},
	"CRY-013": {ID: "CRY-013", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Weak KDF iteration/cost factor", Description: "PBKDF2 iterations < 10000 or bcrypt cost < 10 makes offline password cracking cheap.", Remediation: "Increase PBKDF2 iterations (>= 100000 recommended) or bcrypt cost (>= 10-12).", CWE: "CWE-916"},
	"CRY-014": {ID: "CRY-014", Category: "crypto", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Token signing key derived only from DB column without server pepper", Description: "Deriving signing keys purely from DB values (salt/email/id) allows forging tokens if the DB is read.", Remediation: "Mix an external server secret/env pepper (e.g. TOKEN_SECRET) via HMAC.", CWE: "CWE-321"},
}

func cryptoMeta(id string) model.RuleMeta { return cryptoMetaCache[id] }
