//go:build linux

// Package module locates the installed Magisk module and writes its files.
package module

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const DefaultDir = "/data/adb/modules/gki_hotspot_shield"

// Dir is the directory containing the daemon binary, i.e. the
// module's own directory wherever the root manager installed it.
func Dir() string {
	exe, err := os.Executable()
	if err != nil {
		return DefaultDir
	}
	return filepath.Dir(exe)
}

func ConfigPath() string {
	return filepath.Join(Dir(), "config.conf")
}

func WebrootFile() string {
	return filepath.Join(Dir(), "webroot", "index.html")
}

// WriteFileAtomic writes via a temp file + rename, so readers never see a
// partial file and an existing symlink at path is replaced, not followed.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, errors.Join(werr, cerr))
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
