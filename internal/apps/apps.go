//go:build linux

// Package apps lists the phone's installed apps for the dashboard's app
// picker (SPLIT_EXCLUDE_APPS).
package apps

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// App is one installed package. UID is its user-0 UID (the app ID).
type App struct {
	Package string `json:"package"`
	UID     int    `json:"uid"`
	System  bool   `json:"system"`
}

// PackagesList is Android's list of installed packages (root-readable).
var PackagesList = "/data/system/packages.list"

// thirdParty returns the packages that are not part of the system image, or
// nil if that can't be told (then every app counts as a user app).
var thirdParty = func() map[string]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "cmd", "package", "list", "packages", "-3").Output()
	if err != nil {
		return nil
	}
	return parsePackageNames(strings.NewReader(string(out)))
}

// parsePackageNames reads "package:NAME" lines (pm list packages).
func parsePackageNames(r io.Reader) map[string]bool {
	names := map[string]bool{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if name, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), "package:"); ok && name != "" {
			names[name] = true
		}
	}
	return names
}

// parsePackagesList reads packages.list lines: "NAME APPID ...".
func parsePackagesList(r io.Reader) []App {
	var list []App
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid < 0 {
			continue
		}
		list = append(list, App{Package: fields[0], UID: uid})
	}
	return list
}

// List returns the installed packages, sorted by name.
func List() ([]App, error) {
	f, err := os.Open(PackagesList)
	if err != nil {
		return nil, fmt.Errorf("read installed apps: %w", err)
	}
	defer f.Close()
	list := parsePackagesList(f)
	if user := thirdParty(); user != nil {
		for i := range list {
			list[i].System = !user[list[i].Package]
		}
	}
	slices.SortFunc(list, func(a, b App) int { return strings.Compare(a.Package, b.Package) })
	return list, nil
}
