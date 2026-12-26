package trust

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// KeyInfo describes one public key found on this machine.
type KeyInfo struct {
	Path        string
	Type        string
	Comment     string
	Fingerprint string // OpenSSH style, e.g. SHA256:ab12...
}

// LocalKeyFingerprints reads ~/.ssh/authorized_keys and ~/.ssh/*.pub and
// returns their SHA256 fingerprints. These are the exact strings that sshd
// prints in "Accepted publickey ... SHA256:..." log lines, so a user can copy
// one into the trusted_logins config.
func LocalKeyFingerprints() []KeyInfo {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}

	sshDir := filepath.Join(home, ".ssh")
	var files []string
	if entries, err := os.ReadDir(sshDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if name == "authorized_keys" || strings.HasSuffix(name, ".pub") {
				files = append(files, filepath.Join(sshDir, name))
			}
		}
	}
	sort.Strings(files)

	var out []KeyInfo
	seen := make(map[string]bool)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			fp := fingerprintOf(fields[1])
			if fp == "" || seen[fp] {
				continue
			}
			seen[fp] = true
			info := KeyInfo{Path: file, Type: fields[0], Fingerprint: fp}
			if len(fields) > 2 {
				info.Comment = strings.Join(fields[2:], " ")
			}
			out = append(out, info)
		}
	}

	return out
}

func fingerprintOf(base64Key string) string {
	blob, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil || len(blob) == 0 {
		return ""
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + strings.TrimSuffix(base64.StdEncoding.EncodeToString(sum[:]), "=")
}
