package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var noTerminal = &syscall.SysProcAttr{Setsid: true}

func TestIsPasswordPrompt(t *testing.T) {
	for prompt, want := range map[string]bool{
		"user@host's password: ":                             true,
		"user@token-server's password: ":                     true,
		"(user@otp.example.com) Password: ":                  true,
		"(user@host) 请输入密码：":                                 true,
		"Password for 'https://me@token.example.com': ":      true,
		"(user@host) Verification code: ":                    false,
		"(user@host) One-time password: ":                    false,
		"(user@host) 动态口令：":                                  false,
		"(user@host) New password: ":                         false,
		"Enter passphrase for key '/Users/me/.ssh/id_rsa': ": false,
		"Username for 'https://example.com': ":               false,
		"The authenticity of host 'password.example.com' can't be established.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ": false,
	} {
		if got := isPasswordPrompt(prompt); got != want {
			t.Errorf("%q: got %v", prompt, got)
		}
	}
}

func TestFirstQuestion(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	for _, test := range []struct {
		pid  int
		now  time.Time
		want bool
	}{{1, now, true}, {2, now, true}, {1, now.Add(time.Second), false}, {1, now.Add(time.Hour), true}} {
		if got, err := firstQuestion(dir, test.pid, test.now); err != nil || got != test.want {
			t.Errorf("%+v: got %v, %v", test, got, err)
		}
	}
}

type sshServer struct {
	port     string
	attempts atomic.Int32
}

func startSSH(t *testing.T, configure func(*ssh.ServerConfig, func(string) error)) *sshServer {
	t.Helper()
	s := &sshServer{}
	config := &ssh.ServerConfig{MaxAuthTries: 10}
	configure(config, func(password string) error {
		s.attempts.Add(1)
		if password != "right-password" {
			return errors.New("wrong password")
		}
		return nil
	})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	_, s.port, _ = net.SplitHostPort(listener.Addr().String())
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSSH(conn, config)
		}
	}()
	return s
}

func serveSSH(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		for request := range requests {
			_ = request.Reply(request.Type == "exec", nil)
			if request.Type == "exec" {
				_, _ = channel.Write([]byte("logged in with right-password\n"))
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{3}))
				channel.Close()
			}
		}
	}
}

func byPassword(c *ssh.ServerConfig, check func(string) error) {
	c.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		return nil, check(string(password))
	}
}

func byQuestion(prompt string) func(*ssh.ServerConfig, func(string) error) {
	return func(c *ssh.ServerConfig, check func(string) error) {
		c.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ask("", "", []string{prompt}, []bool{false})
			if err != nil {
				return nil, err
			}
			return nil, check(answers[0])
		}
	}
}

func sshArgs(t *testing.T, s *sshServer, hostKeys string) []string {
	return []string{"run", "nas", "--", "/usr/bin/ssh", "-F", "none", "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
		"-o", "UserKnownHostsFile=" + filepath.Join(t.TempDir(), "known_hosts"), "-o", "StrictHostKeyChecking=" + hostKeys,
		"-o", "LogLevel=ERROR", "-p", s.port, "user@127.0.0.1", "hostname"}
}

func TestSSHLogsIn(t *testing.T) {
	useKeychain(t)
	save(t, "nas", "right-password")
	for name, method := range map[string]func(*ssh.ServerConfig, func(string) error){
		"password": byPassword, "keyboard-interactive": byQuestion("Password: "),
	} {
		t.Run(name, func(t *testing.T) {
			s := startSSH(t, method)
			expect(t, passwoven(t, "", sshArgs(t, s, "accept-new")...), 3, "logged in with ******\n", "")
		})
	}
}

func TestSSHOffersAWrongPasswordOnce(t *testing.T) {
	useKeychain(t)
	save(t, "nas", "wrong-password")
	for name, method := range map[string]func(*ssh.ServerConfig, func(string) error){
		"password": byPassword, "keyboard-interactive": byQuestion("Password: "),
	} {
		t.Run(name, func(t *testing.T) {
			s := startSSH(t, method)
			expect(t, passwoven(t, "", sshArgs(t, s, "accept-new")...), 143, "", "the password nas was rejected")
			if n := s.attempts.Load(); n != 1 {
				t.Errorf("the server got %d passwords", n)
			}
		})
	}
}

func TestSSHLeavesOtherQuestionsToAPerson(t *testing.T) {
	useKeychain(t)
	save(t, "nas", "right-password")

	s := startSSH(t, byQuestion("Verification code: "))
	expect(t, passwoven(t, "", sshArgs(t, s, "accept-new")...), 143, "", "Verification code:")
	if n := s.attempts.Load(); n != 0 {
		t.Errorf("the server got %d answers", n)
	}

	s = startSSH(t, byPassword)
	got := passwoven(t, "", sshArgs(t, s, "ask")...)
	if got.code == 0 || !strings.Contains(got.stderr, "run this command in a terminal") || s.attempts.Load() != 0 {
		t.Errorf("unknown host: got %+v after %d attempts", got, s.attempts.Load())
	}
}
