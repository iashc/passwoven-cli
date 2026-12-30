// Command passwoven lets scripts and coding agents use passwords by name.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Set by release.sh.
var version = "dev"

const usage = `Usage:
  passwoven set <name>                         Save or update a password (hidden input)
  passwoven list                               List names, never passwords
  passwoven rm <name>                          Delete a password
  passwoven run <[VAR=]name>... -- <command>   Run a command with passwords

Passwords for run (both forms can be combined):
  VAR=name   Put the password in this environment variable
  name       Answer when ssh or git asks for a password (at most one)

Examples:
  passwoven run MYSQL_PWD=db -- mysql -h 127.0.0.1 -u root
  passwoven run nas -- ssh user@host 'df -h'

Passwords are stored in the macOS keychain. Once saved, any program running as you
can use them without asking. Unless the output is a terminal, passwords in it are
replaced with ` + masked + `.
`

// Distinguishes passwoven's own failures from the command's, as env and docker do.
const exitFailure = 125

var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/@-]*$`)

func main() {
	if filepath.Base(os.Args[0]) == askpassName {
		os.Exit(askpass(os.Args[1:]))
	}
	code, err := dispatch(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "passwoven: %v\n", err)
		code = exitFailure
	}
	os.Exit(code)
}

func dispatch(args []string) (int, error) {
	if len(args) == 0 {
		return 0, errors.New("missing command, see passwoven --help")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0, nil
	case "--version":
		fmt.Println("passwoven " + version)
		return 0, nil
	case "run":
		return run(rest)
	case "list":
		if len(rest) != 0 {
			return 0, errors.New("list takes no arguments")
		}
		names, err := listNames()
		for _, name := range names {
			fmt.Println(name)
		}
		return 0, err
	case "set", "rm":
		if len(rest) != 1 {
			return 0, fmt.Errorf("%s takes exactly one name", action)
		}
		if err := checkName(rest[0]); err != nil {
			return 0, err
		}
		if action == "rm" {
			return 0, removePassword(rest[0])
		}
		return 0, set(rest[0])
	}
	return 0, fmt.Errorf("unknown command %q, see passwoven --help", action)
}

func checkName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid name %q: use letters, digits and . _ / @ -, starting with a letter, digit or _", name)
	}
	return nil
}

func set(name string) error {
	password, err := readPassword(name)
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("no password entered, nothing saved")
	}
	if err := savePassword(name, password); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Saved %s (%d characters)\n", name, utf8.RuneCountInString(password))
	if len(password) < minMasked {
		fmt.Fprintf(os.Stderr, "Warning: passwords shorter than %d characters are not masked in command output\n", minMasked)
	}
	return nil
}

func readPassword(name string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		input, err := io.ReadAll(os.Stdin)
		return strings.TrimSuffix(strings.TrimSuffix(string(input), "\n"), "\r"), err
	}
	// In line mode the terminal cuts pasted input off at 1024 characters.
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	screen := struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stderr}
	password, err := term.NewTerminal(screen, "").ReadPassword("Password for " + name + ": ")
	if errors.Is(err, io.EOF) {
		fmt.Fprint(os.Stderr, "\r\n")
		return "", errors.New("cancelled")
	}
	return password, err
}
