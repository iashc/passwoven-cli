# passwoven

`passwoven` lets scripts and coding agents use passwords by name, without knowing them. The passwords are stored in the macOS keychain.

It is separate from the Passwoven browser extension and cannot read Apple Passwords: you save the passwords it uses yourself.

## Installation

Requires a Mac with Apple silicon.

```bash
brew install iashc/tap/passwoven
```

## Usage

Save a password once in a terminal, then use it by name:

```bash
passwoven set nas
passwoven run nas -- ssh user@host 'df -h'

passwoven set db
passwoven run MYSQL_PWD=db -- mysql -h 127.0.0.1 -u root
```

| Command                                      | Purpose                                  |
| -------------------------------------------- | ---------------------------------------- |
| `passwoven set <name>`                       | Save or update a password (hidden input) |
| `passwoven list`                             | List names, never passwords              |
| `passwoven rm <name>`                        | Delete a password                        |
| `passwoven run <[VAR=]name>... -- <command>` | Run a command with passwords             |

`run` takes passwords in two forms, which can be combined:

- `VAR=name` puts the password in this environment variable.
- `name` answers when `ssh` or `git` asks for a password. Each `ssh` or `git` process gets it once, so that a wrong password is not retried until the account is locked. Other questions, such as host keys and one-time codes, still go to your terminal. For `git` over HTTPS, put the username in the URL: `https://user@host/repo.git`.

`run` exits with the code of the command, or with 125 when `passwoven` itself fails.

## Security

**Saving a password is the permission to use it.** Any program that runs as you can then use it without asking. Do not save passwords that an agent must not use on its own.

Unless the output is a terminal, passwords in it are replaced with `******`. This only keeps them from ending up in logs or an agent's context by accident. Encoded passwords, passwords written to files, and passwords shorter than 6 characters are not masked.

## Development

```bash
go vet ./... && go test ./...
go build -o ~/.local/bin/passwoven .
```

The tests use a temporary keychain and a local SSH server. They do not touch your passwords.

## Release

```bash
./release.sh 0.1.0
```

This runs the tests and writes the package and its Homebrew formula to `dist`. After pushing the commit to `main`, add `--publish` to also push the tag `v0.1.0`, create the GitHub release and update [iashc/tap](https://github.com/iashc/homebrew-tap).
