# passwoven

A Go command for macOS that lets scripts and coding agents use passwords by name. The formula and the command are called `passwoven`; the repository is `passwoven-cli`, because `passwoven` is the browser extension.

- `run.go` starts the command, `askpass.go` answers ssh and git, `mask.go` hides passwords in the output, `keychain.go` stores them.
- Reach the keychain only through `/usr/bin/security`. An item trusts the program that created it, so direct access would ask the user again after every build.
- Pass passwords to `security` on stdin, never as arguments.
- Saving a password is the user's permission to use it. Do not add a confirmation to `run`.
- Messages are in English.
- `./release.sh <version> --publish` makes a release public. Run it only when asked.

Before you finish a change, run `go vet ./... && go test ./...`.
