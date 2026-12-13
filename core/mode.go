package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// DefaultSecretFileMode is the mode a revealed secret gets when none was declared.
const DefaultSecretFileMode = SecretFileMode(0o600)

// SecretFileMode holds the permission bits a revealed secret is written with. The
// zero value means DefaultSecretFileMode
//
// It is encoded as an octal string ("0644") in the audit log.
type SecretFileMode uint32

// ParseSecretFileMode parses an octal mode in the form "0644" or "0o644". The
// leading zero is required
func ParseSecretFileMode(s string) (SecretFileMode, error) {
	digits, ok := strings.CutPrefix(strings.ToLower(s), "0o")
	if !ok {
		if len(s) < 2 || s[0] != '0' {
			return 0, fmt.Errorf("invalid mode %q: write it in octal with a leading zero, e.g. 0644", s)
		}
		digits = s[1:]
	}

	n, err := strconv.ParseUint(digits, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid mode %q: write it in octal with a leading zero, e.g. 0644", s)
	}

	m := SecretFileMode(n)
	if m == 0 {
		// Zero would otherwise read as "the default" further down.
		return 0, fmt.Errorf("invalid mode %s: the owner must be able to read the secret", s)
	}

	if err := m.Validate(); err != nil {
		return 0, err
	}

	return m, nil
}

// Validate rejects anything but permission bits and modes the owner cannot read
func (m SecretFileMode) Validate() error {
	if m == 0 {
		return nil
	}

	if m&^0o777 != 0 {
		return fmt.Errorf("invalid mode %s: only permission bits (0777) are allowed", m)
	}

	if m&0o400 == 0 {
		return fmt.Errorf("invalid mode %s: the owner must be able to read the secret", m)
	}

	return nil
}

// Perm returns the effective permission bits, resolving zero to DefaultSecretFileMode.
func (m SecretFileMode) Perm() fs.FileMode {
	if m == 0 {
		return fs.FileMode(DefaultSecretFileMode)
	}

	return fs.FileMode(m)
}

// DirPerm returns the mode a directory above a secret with this mode needs:
// rwx for the owner, r-x for group and other if the secret grants them anything.
func (m SecretFileMode) DirPerm() fs.FileMode {
	perm, dir := m.Perm(), fs.FileMode(0o700)
	if perm&0o070 != 0 {
		dir |= 0o050
	}

	if perm&0o007 != 0 {
		dir |= 0o005
	}

	return dir
}

// Canonical returns the mode as stored in states and entries: zero for
// DefaultSecretFileMode, the permission bits otherwise.
func (m SecretFileMode) Canonical() SecretFileMode {
	if m.Perm() == DefaultSecretFileMode.Perm() {
		return 0
	}

	return SecretFileMode(m.Perm())
}

// String renders the effective mode in octal with a leading zero ("0600").
func (m SecretFileMode) String() string {
	return fmt.Sprintf("%04o", uint32(m.Perm()))
}

// MarshalJSON encodes the mode as an octal string.
func (m SecretFileMode) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.String())
}

// UnmarshalJSON decodes an octal string as written by MarshalJSON.
func (m *SecretFileMode) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errors.New("mode must be an octal string like \"0644\"")
	}

	parsed, err := ParseSecretFileMode(s)
	if err != nil {
		return err
	}

	*m = parsed
	return nil
}
