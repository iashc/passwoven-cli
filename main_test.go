package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testKeychain = "PASSWOVEN_TEST_KEYCHAIN"

// With a test keychain in the environment, the test binary acts as passwoven.
func TestMain(m *testing.M) {
	if keychain = os.Getenv(testKeychain); keychain != "" {
		main()
	}
	os.Exit(m.Run())
}

func useKeychain(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.keychain-db")
	for _, args := range [][]string{{"create-keychain", "-p", "test", path}, {"unlock-keychain", "-p", "test", path}} {
		if out, err := exec.Command("/usr/bin/security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %s: %v: %s", args[0], err, out)
		}
	}
	keychain = path
	t.Cleanup(func() {
		keychain = ""
		_ = exec.Command("/usr/bin/security", "delete-keychain", path).Run()
	})
}

func save(t *testing.T, name, password string) {
	t.Helper()
	if err := savePassword(name, password); err != nil {
		t.Fatal(err)
	}
}

type result struct {
	code           int
	stdout, stderr string
}

// passwoven runs without a terminal, as agents do.
func passwoven(t *testing.T, input string, args ...string) result {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), testKeychain+"="+keychain)
	cmd.Stdin = strings.NewReader(input)
	cmd.SysProcAttr = noTerminal
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return result{cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()}
}

func expect(t *testing.T, got result, code int, stdout, stderrPart string) {
	t.Helper()
	if got.code != code || got.stdout != stdout || !strings.Contains(got.stderr, stderrPart) {
		t.Errorf("got %+v, want code %d, stdout %q, stderr with %q", got, code, stdout, stderrPart)
	}
}

func TestSetListRemove(t *testing.T) {
	useKeychain(t)
	expect(t, passwoven(t, "", "list"), 0, "", "")
	expect(t, passwoven(t, "first-pass\n", "set", "db"), 0, "", "Saved db (10 characters)")
	expect(t, passwoven(t, "second-pass", "set", "db"), 0, "", "Saved db")
	expect(t, passwoven(t, "abc", "set", "bastion/ops"), 0, "", "are not masked")
	expect(t, passwoven(t, "", "list"), 0, "bastion/ops\ndb\n", "")
	if password, err := loadPassword("db"); err != nil || password != "second-pass" {
		t.Errorf("got %q, %v", password, err)
	}
	expect(t, passwoven(t, "", "rm", "db"), 0, "", "")
	expect(t, passwoven(t, "", "rm", "db"), 125, "", "no password named db")
	expect(t, passwoven(t, "", "list"), 0, "bastion/ops\n", "")
	expect(t, passwoven(t, "", "set", "db"), 125, "", "no password entered")
	expect(t, passwoven(t, "x", "set", "-db"), 125, "", "invalid name")
}

func TestPasswordsSurviveTheKeychain(t *testing.T) {
	useKeychain(t)
	for _, password := range []string{
		"plain", ` "quoted" \ $x 'y' #z `, "0x4142", "-dash", "密码abc", "tab\tand\nline", "4142",
		strings.Repeat("token.", 600), `"`, `\`,
	} {
		save(t, "item", password)
		if got, err := loadPassword("item"); err != nil || got != password {
			t.Errorf("saved %q, got %q, %v", password, got, err)
		}
	}
	if err := savePassword("item", strings.Repeat("x", 5000)); err == nil {
		t.Error("a password too long for one command was accepted")
	}
}

func TestRunSetsVariables(t *testing.T) {
	useKeychain(t)
	save(t, "db", "db-secret")
	save(t, "api", "api-secret")
	got := passwoven(t, "", "run", "A=db", "B=api", "--", "sh", "-c", `[ "$A,$B" = db-secret,api-secret ] && [ -z "$SSH_ASKPASS" ] && echo ok`)
	expect(t, got, 0, "ok\n", "")
}

func TestRunMasksOutput(t *testing.T) {
	useKeychain(t)
	save(t, "db", "db-secret")
	got := passwoven(t, "", "run", "A=db", "--", "sh", "-c", `echo "out $A"; echo "err $A" >&2`)
	expect(t, got, 0, "out ******\n", "err ******\n")
	if strings.Contains(got.stderr, "db-secret") {
		t.Error("stderr shows the password")
	}
}

func TestRunPassesOnInputAndExitCode(t *testing.T) {
	useKeychain(t)
	save(t, "db", "db-secret")
	expect(t, passwoven(t, "hello", "run", "A=db", "--", "cat"), 0, "hello", "")
	expect(t, passwoven(t, "", "run", "A=db", "--", "sh", "-c", "exit 7"), 7, "", "")
	expect(t, passwoven(t, "", "run", "A=db", "--", "sh", "-c", "kill -TERM $$"), 143, "", "")
	expect(t, passwoven(t, "", "run", "A=db", "--", "no-such-command"), 125, "", "cannot run no-such-command")
}

func TestRunStartsNothingWithoutThePassword(t *testing.T) {
	useKeychain(t)
	save(t, "db", "db-secret")
	marker := filepath.Join(t.TempDir(), "started")
	for _, missing := range []string{"nope", "B=nope"} {
		got := passwoven(t, "", "run", "A=db", missing, "--", "touch", marker)
		expect(t, got, 125, "", "passwoven set nope")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the command ran")
	}
}

func TestParseRun(t *testing.T) {
	req, err := parseRun([]string{"A=x", "nas", "B=y/z", "--", "cmd", "--", "C=d"})
	if err != nil || req.answer != "nas" || len(req.variables) != 2 || req.variables[1] != (variable{"B", "y/z"}) ||
		strings.Join(req.command, " ") != "cmd -- C=d" {
		t.Errorf("got %+v, %v", req, err)
	}
	for _, args := range [][]string{{}, {"nas"}, {"nas", "--"}, {"--", "ls"}, {"a", "b", "--", "ls"}, {"1A=x", "--", "ls"}, {"A=", "--", "ls"}, {"=x", "--", "ls"}} {
		if _, err := parseRun(args); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}
