# Tracing one change

**This is a prototype made for an exercise.** The site, people, keys and host
are invented. tendcf has no screen that shows a change like this. Each section
says where its content came from:

- **TOOL OUTPUT**: printed by tendcf's code, run on the invented inputs on one
  development computer. No device was involved.
- **ASSEMBLED**: put together by the exercise's own script, using tendcf's
  formats.
- **INVENTED**: written by hand.

## Background

A *site* declares the services its hosts should run. It can import another
author's published declarations (a *recipe*) under a namespace, pinned to one
revision. A *compiler* turns the declarations into one *goal file* per host. The
host compares it with the goal it last accepted. A change is accepted when a
signed *approval record* satisfies the host's list of trusted keys. A *report
row* records what a host's agent observed or did.

## 1. Host and trusted keys — INVENTED keys, TOOL OUTPUT goal file

Host `mac`, device key:

```text
ed25519:d9e8e868808a824fc8318a1ec5d5d9427217267c933ed64729117aaac7b77502
```

Keys listed in the goal the host had accepted before this change:

```text
ed25519:3189d630ccf9d0ffec71dbe837c00a77d0c881dbf34543731555f106279f3870  role: owner
ed25519:72fd391949fa89f034893d414bb774defd7f8fd8b06586ea849db941abdf037d  role: covered-signer
```

## 2. The site's declaration before the change — INVENTED (`services.yml`)

```text
  1  # SYNTHETIC. The site owner's own declarations.
  2  contract_version: 4
  3  domains:
  4    supervision:
  5      description: "Daemons on the example host"
  6      comprehensive: true
  7  bundles:
  8    web:
  9      description: "Web edge"
 10      domain: supervision
 11  services:
 12    - name: web-proxy
 13      description: "The site's own web proxy"
 14      domain: supervision
 15      bundle: web
 16      platform: macos
 17      hosts: [mac]
 18      runs_as: _www
 19      command: [/opt/example/private/bin/caddy, run, --config, /etc/example/private/Caddyfile]
 20      working_dir: /var/lib/example-proxy
 21      managed_by: cfengine
 22      launchd:
 23        label: com.example.web.proxy
 24        domain: system
 25        run_at_load: true
 26        keep_alive: true
 27      provides: ["port:443"]
```

## 3. The recipe the site started to import — INVENTED (`services.yml`, namespace `shared`)

```text
  1  # SYNTHETIC. A published recipe the site imports.
  2  contract_version: 4
  3  domains:
  4    supervision:
  5      description: "Recipe daemons"
  6      comprehensive: true
  7  bundles:
  8    web:
  9      description: "Web edge"
 10      domain: supervision
 11  services:
 12    - name: web-proxy
 13      description: "Recipe web proxy"
 14      domain: supervision
 15      bundle: web
 16      platform: macos
 17      hosts: [mac]
 18      runs_as: _www
 19      command: [/opt/example/shared/bin/caddy, run, --config, /etc/example/shared/Caddyfile]
 20      working_dir: /var/lib/example-proxy
 21      managed_by: cfengine
 22      launchd:
 23        label: com.shared.web.proxy
 24        domain: system
 25        run_at_load: true
 26        keep_alive: true
 27      provides: ["port:443"]
```

Pin recorded by the site (`site.lock` entry):

```json
{
  "namespace": "shared",
  "ref": "main",
  "rev": "08fb7054ad21ea68a3a696d3909f8ad8db78c8f1",
  "tree": "0a87fde5322b1488c636305632fb7222bce9d05f",
  "type": "git",
  "url": "https://example.invalid/shared-recipes"
}
```

## 4. First attempt to compile with the recipe — TOOL OUTPUT

```text
tendcf: REFUSED: token 'port:443' on host 'mac' is provided by 2 services: 'web-proxy' (site/services.yml:12), 'shared.web-proxy' (cache/0a87fde5322b1488c636305632fb7222bce9d05f/site/services.yml:12). Resolution: only one may provide it — remove the duplicate `provides` entry, or rename/move one service
tendcf: 1 finding(s); no goal file written
```

## 5. The site's declaration after an edit — INVENTED (`services.yml`)

```text
  1  # SYNTHETIC. The site owner's own declarations.
  2  contract_version: 4
  3  domains:
  4    supervision:
  5      description: "Daemons on the example host"
  6      comprehensive: true
  7  bundles:
  8    web:
  9      description: "Web edge"
 10      domain: supervision
 11  services:
 12    - name: web-proxy
 13      description: "The site's own web proxy"
 14      domain: supervision
 15      bundle: web
 16      platform: macos
 17      runs_as: _www
 18      command: [/opt/example/private/bin/caddy, run, --config, /etc/example/private/Caddyfile]
 19      working_dir: /var/lib/example-proxy
 20      managed_by: cfengine
 21      launchd:
 22        label: com.example.web.proxy
 23        domain: system
 24        run_at_load: true
 25        keep_alive: true
 26      provides: ["port:443"]
```

Messages from the second compile (TOOL OUTPUT):

```text
tendcf: note: verified pinned foreign input(s) [shared@0a87fde5322b] from offline input cache against site.lock sha256:781cd9211d334751b724415cdc5f32855ac3684c2a4383004ade9fbe0eebe21e
tendcf: note: site/services.yml:12: service 'web-proxy' has neither `hosts` nor `role`; it is declared on no host and is not rendered
```

## 6. Difference between the accepted goal and the new one — TOOL OUTPUT

```json
{
  "baseline_sha256": "sha256:e3dd37d0cc542a57528b316910406b5e37f85d9b4eab34635f94ae287d3fee1f",
  "host": "ed25519:d9e8e868808a824fc8318a1ec5d5d9427217267c933ed64729117aaac7b77502",
  "hunks": {
    "supervision": {
      "service": {
        "com.example.web.proxy": {
          "old": {
            "bundle": "web",
            "command": [
              "/opt/example/private/bin/caddy",
              "run",
              "--config",
              "/etc/example/private/Caddyfile"
            ],
            "run_as": "_www",
            "state": "present",
            "unit": {
              "launchd": {
                "domain": "system",
                "keep_alive": true,
                "run_at_load": true
              }
            },
            "working_dir": "/var/lib/example-proxy"
          }
        },
        "com.shared.web.proxy": {
          "new": {
            "bundle": "shared--web",
            "command": [
              "/opt/example/shared/bin/caddy",
              "run",
              "--config",
              "/etc/example/shared/Caddyfile"
            ],
            "run_as": "_www",
            "state": "present",
            "unit": {
              "launchd": {
                "domain": "system",
                "keep_alive": true,
                "run_at_load": true
              }
            },
            "working_dir": "/var/lib/example-proxy"
          }
        }
      }
    }
  },
  "proposed_sha256": "sha256:7a28c3ead9b240d379f509d75209c1b74fc4ee38159356d1c465b7802e7bbd71",
  "schema_version": 9
}
```

## 7. An approval record signed with this key — ASSEMBLED, then given to tendcf

```text
ed25519:72fd391949fa89f034893d414bb774defd7f8fd8b06586ea849db941abdf037d
```

What tendcf's approval code returned (TOOL OUTPUT):

```json
{
  "accepted": false,
  "code": "signer_not_owner",
  "error": "TrustRootError",
  "message": "signer_not_owner: per-change record requires baseline owner role; got 'covered-signer'",
  "store_baseline_sha256_after": "sha256:e3dd37d0cc542a57528b316910406b5e37f85d9b4eab34635f94ae287d3fee1f"
}
```

## 8. A second approval record — ASSEMBLED (signature omitted here)

```json
{
  "approval_seq": 1,
  "baseline_sha256": "sha256:e3dd37d0cc542a57528b316910406b5e37f85d9b4eab34635f94ae287d3fee1f",
  "ceremony_class": "ordinary",
  "host": "ed25519:d9e8e868808a824fc8318a1ec5d5d9427217267c933ed64729117aaac7b77502",
  "nonce": "RvI9NCX869-UpW4LfAaS9EQa7SN4vrGI",
  "proposed_sha256": "sha256:7a28c3ead9b240d379f509d75209c1b74fc4ee38159356d1c465b7802e7bbd71",
  "record_kind": "per-change",
  "schema_version": 9,
  "sig_alg": "ed25519",
  "signer": "ed25519:3189d630ccf9d0ffec71dbe837c00a77d0c881dbf34543731555f106279f3870",
  "verdict": "accept"
}
```

What tendcf's approval code returned (TOOL OUTPUT):

```json
{
  "accepted": true,
  "approval_seq": 1,
  "decision": "applied",
  "proposed_sha256": "sha256:7a28c3ead9b240d379f509d75209c1b74fc4ee38159356d1c465b7802e7bbd71",
  "store_baseline_sha256_after": "sha256:7a28c3ead9b240d379f509d75209c1b74fc4ee38159356d1c465b7802e7bbd71"
}
```

## 9. Audit log entry — ASSEMBLED with tendcf's log format

```json
{
  "boot_id": "00000000-0000-4000-8000-000000000000",
  "data": {
    "ceremony_class": "ordinary",
    "decided_at": "2026-11-29T15:00:00Z",
    "decision_sha256": "sha256:a68dd09c6a7ae27145fe40511fee4a5d4865f05b29f52a2a60c746aa5453f5ca",
    "key_id": "ed25519:3189d630ccf9d0ffec71dbe837c00a77d0c881dbf34543731555f106279f3870",
    "verdict": "accept"
  },
  "h": "sha256:39dfde15e1f099e3937baeec41e15da8dcd42ee204ef44caf74d356a58a2478e",
  "host": "mac",
  "mono_ms": 1000,
  "prev": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "seq": 1,
  "src": "tendcf",
  "ts": "2026-11-29T15:00:01Z",
  "type": "consent_decision",
  "v": 1
}
```

## 10. Observations from the host — INVENTED (no device ran)

For this exercise, read these as what the host's agent reported later.

```yaml
- row_type: promise_outcome
  device: mac
  recorded_at: '2026-11-29T15:07:00Z'
  release: example-release-2
  domain: supervision
  bundle: shared--web
  entry: com.shared.web.proxy
  mode: enforce
  outcome: repaired
  message: 'SYNTHETIC: the agent reported that it loaded the job'
- row_type: domain_coverage
  device: mac
  recorded_at: '2026-11-29T15:07:00Z'
  release: example-release-2
  domain: supervision
  managed: 1
  not_yet_migrated: 0
  deliberately_unmanaged: 0
  extra_scan: complete
  extra_entries: 1
  two_writers: 0
  unmet_absence: 0
```

## Questions

Answer from this document only. "It does not say" is a valid answer when true;
say what you would need. Please say which section each answer rests on.

1. Which declaration supplied the command line that was approved? Name the
   author's side (the site or the recipe) and the line where the service is
   declared.
2. Why did the first compile with the recipe fail, and what edit let the second
   one succeed?
3. Using only sections 1 and 6, can you tell which author wrote the new
   service? What in them helps, and what is missing?
4. Which key could authorize this change on this host? Could the key in section
   7 do so?
5. Section 8's result says `applied`. What does that establish about the host,
   and what does it not?
6. What was observed about the new proxy after the change, and how much would
   you trust it here?
7. Is the site's old proxy still running?
8. If the new proxy turned out to be wrong, whom would you ask to change it, and
   where would the change be made?
9. What information did you need that this document did not give you?

## Answer sheet

For each question: answer; sections used; confidence (low, medium or high);
anything missing.
