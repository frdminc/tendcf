# File format: site service model (YAML)

Three files describe the site.

- `services.yml`: one record per service.
- `roles.yml`: which host holds which role.
- `launchd-writers.yml`: which tool owns which launchd label prefix.

## A service record

| Key | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Unique lowercase identifier, for example `backup-sync` |
| `description` | no | Free text |
| `domain` | yes | A key under the top-level `domains` |
| `bundle` | yes | A key under the top-level `bundles` |
| `platform` | yes | `macos` here |
| `hosts` | no | List of host names that run the service |
| `runs_as` | yes | Account the process runs as |
| `command` | yes | Argument list; the first item is the program path |
| `working_dir` | no | Defaults to `/` |
| `env` | no | Map of environment variable name to **secret name** |
| `managed_by` | yes | `cfengine` for services this site manages |
| `launchd.label` | yes | The launchd label; its prefix must be declared in `launchd-writers.yml` |
| `launchd.domain` | no | `system` (default), `user-gui` or `user-background` |
| `launchd.run_at_load` | no | Start when loaded; defaults to false |
| `launchd.keep_alive` | no | Restart when it exits; defaults to false |

Unknown keys are errors. Optional `provides` and `requires` lists name what a
service supplies and needs, as `kind:name` tokens.

## How your files are checked

The site compiler validates the files against their schemas, merges the records
for host `mac`, checks for conflicts and renders the host's goal file. If it
exits with an error, you are shown its message and may repair the files.
