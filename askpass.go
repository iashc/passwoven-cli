package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

// ssh and git run the program in SSH_ASKPASS or GIT_ASKPASS to ask for a password. During `run`
// that is a link with this name to passwoven, in a private directory that also holds the name of
// the password.
const askpassName = "passwoven-askpass"

const (
	nameFile = "name"
	// A process that asks again within this time was given a wrong password.
	retryWindow = 2 * time.Minute
)

var (
	// The wording of ssh and git. Other prompts are the server's, after "(user@host) ".
	standardPrompt = regexp.MustCompile(`^[^\n]+'s password: ?$|^Password for '`)
	promptPrefix   = regexp.MustCompile(`^\([^)\n]*\) `)
	asksPassword   = regexp.MustCompile(`(?i)password|密码|口令`)
	asksOther      = regexp.MustCompile(`(?i)passphrase|yes/no|one[- ]?time|\botp\b|verification|token|new password|验证码|动态|一次性|新密码`)
)

func isPasswordPrompt(prompt string) bool {
	if standardPrompt.MatchString(prompt) {
		return true
	}
	// The host in the prefix may be called something like "token-server".
	text := promptPrefix.ReplaceAllString(prompt, "")
	return asksPassword.MatchString(text) && !asksOther.MatchString(text)
}

// prepareAskpass creates the directory that ssh and git find askpass in. The caller removes it.
func prepareAskpass(name string) (dir string, err error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if dir, err = os.MkdirTemp("", "passwoven-"); err != nil {
		return "", err
	}
	err = errors.Join(
		os.Symlink(self, filepath.Join(dir, askpassName)),
		os.WriteFile(filepath.Join(dir, nameFile), []byte(name), 0o600),
	)
	if err != nil {
		os.RemoveAll(dir)
	}
	return dir, err
}

// firstQuestion reports whether a process has not asked before. Each gets the password once: ssh
// would try a wrong one three times, which can lock the account.
func firstQuestion(dir string, pid int, now time.Time) (bool, error) {
	marker := filepath.Join(dir, strconv.Itoa(pid))
	info, err := os.Stat(marker)
	if err == nil && now.Sub(info.ModTime()) < retryWindow {
		return false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, os.WriteFile(marker, []byte{'\n'}, 0o600)
}

func askpass(args []string) int {
	prompt := strings.Join(args, " ")
	if os.Getenv("SSH_ASKPASS_PROMPT") == "none" {
		// A notice that expects no answer.
		fmt.Fprintln(os.Stderr, prompt)
		return 0
	}
	if !isPasswordPrompt(prompt) {
		return askPerson(prompt)
	}
	dir := filepath.Dir(os.Args[0])
	content, err := os.ReadFile(filepath.Join(dir, nameFile))
	if err != nil {
		return stopAsker(err.Error())
	}
	name := string(content)
	first, err := firstQuestion(dir, os.Getppid(), time.Now())
	if err != nil {
		return stopAsker(err.Error())
	}
	if !first {
		return stopAsker(fmt.Sprintf("the password %s was rejected, not trying again. To update it, run this in a terminal: passwoven set %s", name, name))
	}
	password, err := loadPassword(name)
	if err != nil {
		return stopAsker(err.Error())
	}
	fmt.Println(password)
	return 0
}

func askPerson(prompt string) int {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		if strings.Contains(strings.ToLower(prompt), "passphrase") {
			return 1 // ssh goes on without this key
		}
		return stopAsker(fmt.Sprintf("run this command in a terminal to answer: %s", strings.TrimSpace(prompt)))
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	var answer string
	if strings.Contains(prompt, "yes/no") || strings.HasPrefix(prompt, "Username") {
		answer, err = bufio.NewReader(tty).ReadString('\n')
	} else {
		var secret []byte
		secret, err = term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		answer = string(secret)
	}
	if err != nil {
		return 1
	}
	fmt.Println(strings.TrimRight(answer, "\r\n"))
	return 0
}

// stopAsker ends the program that asked, because ssh would send an empty password instead.
func stopAsker(message string) int {
	fmt.Fprintf(os.Stderr, "passwoven: %s\n", message)
	if err := syscall.Kill(os.Getppid(), syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		fmt.Fprintf(os.Stderr, "passwoven: %v\n", err)
	}
	return 1
}
