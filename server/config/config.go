// Package config loads and saves the filerelayd configuration file.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/erfanheydarzade/NexTalk-FileRelay/server/limits"
)

// File is the on-disk format. It holds secrets and is written with mode 0600.
type File struct {
	ServerSecret string `json:"server_secret"`
	AdminKey     string `json:"admin_key"`
	AdminAddr    string `json:"admin_addr"`
	limits.Set
}

// DefaultPath is the per-user config location of the running OS:
// Linux $XDG_CONFIG_HOME or ~/.config, macOS ~/Library/Application Support,
// Windows %AppData%.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no user config directory (pass --config): %w", err)
	}
	return filepath.Join(dir, "filerelayd", "config.json"), nil
}

func randomHex() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Load reads path. Missing fields keep their defaults.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := &File{AdminAddr: "127.0.0.1:8787", Set: limits.Defaults()}
	if err := json.Unmarshal(raw, f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := f.Set.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// LoadOrCreate loads path, creating it with fresh secrets on first start.
func LoadOrCreate(path string) (f *File, created bool, err error) {
	f, err = Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		f, created, err = &File{AdminAddr: "127.0.0.1:8787", Set: limits.Defaults()}, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	dirty := created
	for _, p := range []*string{&f.ServerSecret, &f.AdminKey} {
		if *p == "" {
			if *p, err = randomHex(); err != nil {
				return nil, false, err
			}
			dirty = true
		}
	}
	if dirty {
		err = Save(path, f)
	}
	return f, created, err
}

// Save replaces the file atomically.
func Save(path string, f *File) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "config-*.tmp") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(append(raw, '\n'))
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
