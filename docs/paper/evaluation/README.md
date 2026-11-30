# Evaluation packets

Two sets of materials for the
[state-1 evidence follow-up](https://github.com/frdminc/tendcf/issues/137).
**Neither has been run: there is no model result and no reader observation
here.**

| Packet | Asks | Start at | Check |
| --- | --- | --- | --- |
| Matched service-edit benchmark | Does an AI author edit more correctly in the Site Model than in launchd property lists, each with its usual validator? | [protocol](edit-benchmark/PROTOCOL.md) | `bench.py check` |
| Operator trace exercise | Can a reader find a change's source, authority and observed state, and say what is unknown? | [protocol](trace-exercise/PROTOCOL.md) | `trace.py verify` |

Run both checks from the repository root:

```sh
uv run --frozen --project compiler python docs/paper/evaluation/edit-benchmark/bench.py check
uv run --frozen --project compiler python docs/paper/evaluation/trace-exercise/trace.py verify
```

The benchmark check needs macOS `plutil`; elsewhere add
`--validator plistlib`, which checks the packet but is not the study validator.
No CI job runs either check today.

Both packets contain their own answer keys. Give a participant or reader only
what that packet's protocol names.
