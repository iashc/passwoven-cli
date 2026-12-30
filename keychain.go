package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

// The keychain trusts the program that created an item. Going through Apple's `security` keeps
// items readable after passwoven, which has no developer signature, is rebuilt.

const (
	service = "passwoven"
	// `security -i` reads 4096 bytes per line, and runs the rest as another command.
	maxCommand       = 4000
	exitItemNotFound = 44
)

// Set only by tests, to stay out of the user's keychains.
var keychain string

func security(input string, args ...string) (stdout, stderr string, err error) {
	if keychain != "" && input == "" {
		args = append(args, keychain)
	}
	cmd := exec.Command("/usr/bin/security", args...)
	cmd.Stdin = strings.NewReader(input)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

func keychainError(name, stderr string, err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == exitItemNotFound {
		return fmt.Errorf("no password named %s, run this in a terminal first: passwoven set %s", name, name)
	}
	return fmt.Errorf("cannot access %s in the keychain: %s (%w)", name, strings.TrimSpace(stderr), err)
}

func loadPassword(name string) (string, error) {
	_, stderr, err := security("", "find-generic-password", "-s", service, "-a", name, "-g")
	if err != nil {
		return "", keychainError(name, stderr, err)
	}
	password, ok := parsePassword(stderr)
	if !ok {
		return "", fmt.Errorf("cannot read %s from the keychain", name)
	}
	return password, nil
}

// parsePassword reads the output of -g, which quotes plain text and prints anything else in hex.
// -w does not tell the two apart.
func parsePassword(output string) (string, bool) {
	for line := range strings.Lines(output) {
		value, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "password: ")
		if !ok {
			continue
		}
		if digits, ok := strings.CutPrefix(value, "0x"); ok {
			digits, _, _ = strings.Cut(digits, " ")
			password, err := hex.DecodeString(digits)
			return string(password), err == nil
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			return value[1 : len(value)-1], true
		}
	}
	return "", false
}

func savePassword(name, password string) error {
	option := "-w " + quote(password)
	if strings.ContainsFunc(password, func(r rune) bool { return r < ' ' || r > '~' }) {
		option = "-X " + hex.EncodeToString([]byte(password))
	}
	command := fmt.Sprintf("add-generic-password -U -s %s -a %s -l %s %s",
		service, quote(name), quote("Passwoven: "+name), option)
	if keychain != "" {
		command += " " + quote(keychain)
	}
	if len(command) > maxCommand {
		return errors.New("the password is too long")
	}
	// On stdin, because arguments are visible to other programs.
	_, stderr, err := security(command+"\n", "-i")
	if err != nil {
		return keychainError(name, stderr, err)
	}
	if saved, err := loadPassword(name); err != nil {
		return err
	} else if saved != password {
		return fmt.Errorf("%s was not saved correctly, try again", name)
	}
	return nil
}

func quote(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

func removePassword(name string) error {
	_, stderr, err := security("", "delete-generic-password", "-s", service, "-a", name)
	if err != nil {
		return keychainError(name, stderr, err)
	}
	return nil
}

func listNames() ([]string, error) {
	// Without -d this prints no passwords.
	stdout, stderr, err := security("", "dump-keychain")
	if err != nil {
		return nil, fmt.Errorf("cannot list the keychain: %s (%w)", strings.TrimSpace(stderr), err)
	}
	return parseNames(stdout), nil
}

func parseNames(dump string) []string {
	var names []string
	for item := range strings.SplitSeq(dump, "\nkeychain: ") {
		if !strings.Contains(item, "\n    \"svce\"<blob>=\""+service+"\"\n") {
			continue
		}
		if _, rest, ok := strings.Cut(item, "\n    \"acct\"<blob>=\""); ok {
			name, _, _ := strings.Cut(rest, "\"\n")
			if checkName(name) == nil {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
