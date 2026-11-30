# File format: launchd property lists (XML)

Each service is one property list named `<Label>.plist`. System daemons live in
`Library/LaunchDaemons/`. Per-user agents live in `Library/LaunchAgents/`.

## Keys used here

| Key | Type | Meaning |
| --- | --- | --- |
| `Label` | string | Unique job label; matches the file name |
| `UserName` | string | Account a system daemon runs as |
| `ProgramArguments` | array of strings | Argument list; the first item is the program path |
| `WorkingDirectory` | string | Working directory; `/` if absent |
| `EnvironmentVariables` | dictionary | Environment variable name to value; at this site the value is a **secret name**, resolved when the service runs |
| `RunAtLoad` | boolean | Start when loaded; false if absent |
| `KeepAlive` | boolean | Restart when it exits; false if absent |

Order your dictionary keys as you like. Keep one top-level `<dict>` per file,
and escape `&`, `<` and `>` inside strings.

## How your files are checked

Every property list is checked with `plutil -lint`. If it reports an error, you
are shown its message and may repair the files.
