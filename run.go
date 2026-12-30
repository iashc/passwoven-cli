package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/term"
)

var validVariable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type request struct {
	variables []variable
	answer    string // name of the password for ssh and git
	command   []string
}

type variable struct{ key, name string }

func parseRun(args []string) (request, error) {
	var req request
	split := slices.Index(args, "--")
	if split < 0 {
		return req, errors.New("run needs -- before the command, for example: passwoven run nas -- ssh user@host")
	}
	if req.command = args[split+1:]; len(req.command) == 0 {
		return req, errors.New("missing command after --")
	}
	for _, arg := range args[:split] {
		key, name, assigned := strings.Cut(arg, "=")
		if !assigned {
			key, name = "", arg
		}
		if err := checkName(name); err != nil {
			return req, err
		}
		switch {
		case assigned && !validVariable.MatchString(key):
			return req, fmt.Errorf("invalid variable name %q", key)
		case assigned:
			req.variables = append(req.variables, variable{key, name})
		case req.answer != "":
			return req, fmt.Errorf("only one password can answer prompts, got %s and %s", req.answer, name)
		default:
			req.answer = name
		}
	}
	if split == 0 {
		return req, errors.New("missing password name before --")
	}
	return req, nil
}

func run(args []string) (int, error) {
	req, err := parseRun(args)
	if err != nil {
		return 0, err
	}

	env := os.Environ()
	var passwords []string
	for _, v := range req.variables {
		password, err := loadPassword(v.name)
		if err != nil {
			return 0, err
		}
		if strings.ContainsRune(password, 0) {
			return 0, fmt.Errorf("%s contains a NUL character and cannot be put in a variable", v.name)
		}
		env = append(env, v.key+"="+password)
		passwords = append(passwords, password)
	}
	if req.answer != "" {
		password, err := loadPassword(req.answer)
		if err != nil {
			return 0, err
		}
		passwords = append(passwords, password)
		dir, err := prepareAskpass(req.answer)
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(dir)
		program := filepath.Join(dir, askpassName)
		env = append(env, "SSH_ASKPASS="+program, "SSH_ASKPASS_REQUIRE=force", "GIT_ASKPASS="+program)
	}

	cmd := exec.Command(req.command[0], req.command[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	finish := connectOutput(cmd, passwords)
	code, err := wait(cmd)
	return code, errors.Join(err, finish())
}

// connectOutput masks the output, except on a terminal, which interactive programs need directly.
// The returned function flushes what is left.
func connectOutput(cmd *exec.Cmd, passwords []string) func() error {
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	var writers []*maskWriter
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		w := newMaskWriter(os.Stdout, passwords)
		cmd.Stdout = w
		writers = append(writers, w)
	}
	if !term.IsTerminal(int(os.Stderr.Fd())) {
		if len(writers) > 0 && sameFile(os.Stdout, os.Stderr) {
			// One pipe for 2>&1 keeps the lines in order.
			cmd.Stderr = cmd.Stdout
		} else {
			w := newMaskWriter(os.Stderr, passwords)
			cmd.Stderr = w
			writers = append(writers, w)
		}
	}
	return func() error {
		var err error
		for _, w := range writers {
			err = errors.Join(err, w.Close())
		}
		return err
	}
}

func sameFile(a, b *os.File) bool {
	infoA, errA := a.Stat()
	infoB, errB := b.Stat()
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func wait(cmd *exec.Cmd) (int, error) {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("cannot run %s: %w", cmd.Args[0], err)
	}
	go func() {
		interactive := term.IsTerminal(int(os.Stdin.Fd()))
		for sig := range signals {
			// The terminal has already sent these to the command.
			if interactive && (sig == syscall.SIGINT || sig == syscall.SIGQUIT) {
				continue
			}
			_ = cmd.Process.Signal(sig)
		}
	}()
	err := cmd.Wait()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return 0, err
	}
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return cmd.ProcessState.ExitCode(), nil
}
