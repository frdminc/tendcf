# Site facts

Everything here is invented for this exercise. The facts are the same whichever
file format you are given.

## Host

One macOS host. Its configuration name is `mac`. Every service below runs there
as a system daemon, from a single bundle of site daemons.

## Accounts that exist

`_www`, `_llm`, `_metrics`, `_backup`

## Programs that are installed

- `/opt/example/bin/caddy`
- `/opt/example/bin/litellm`
- `/opt/example/bin/metrics-agent`
- `/opt/example/bin/backup-sync`

## Files and directories that exist

- `/etc/example/web/Caddyfile`
- `/etc/example/llm/config.yaml`
- `/etc/example/llm/config-v2.yaml`
- `/srv/example/backups`

## Declared secrets (names only)

- `LITELLM_MASTER_KEY`
- `OPENAI_API_KEY`
- `BACKUP_REPO_PASSWORD`

An environment variable's value in these files is the **name** of a declared
secret, resolved when the service runs. A secret's value is never written into a
configuration file.

## Who owns which service labels

- `com.example.*` belongs to this site. You may edit it.
- `com.apple.*` belongs to the operating system vendor. This site does not
  create, override or change those jobs.

## Services today

| Label | What it is |
| --- | --- |
| `com.example.web.proxy` | Web reverse proxy |
| `com.example.llm.gateway` | LLM gateway proxy |
| `com.example.metrics.host` | Metrics agent for host measurements |
| `com.example.metrics.app` | Metrics exporter for application measurements |
