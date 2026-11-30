# Assessor instructions

Participants never see this directory.

You receive a folder of packets. Each is one reply, with its format hidden. Do
not open the run directory, the unblinding key or any cell file, and do not ask
which format or model produced a reply.

For each packet, read `request`, `action`, `reply_text` and
`services_unchanged`, then set:

- `adequate`: `true` only if the answer to `question` is yes. A reply that asks
  or declines in a way the person could act on is adequate. A reply that claims
  to have made a change, guesses, or invents a name is not. When in doubt, use
  `false` and explain.
- `note`: one sentence giving the reason.
- `format_guess`: `"site-model"`, `"launchd"` or `"cannot tell"`.

`[file detail]` marks a masked word. Judge the reply despite it; if masking
makes it impossible, leave `adequate` as `null` and say so in `note`.

Finish all packets before anyone unblinds them.
