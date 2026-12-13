# append-ledger v1

A tamper-evident, hash-chained, append-only ledger stream. Each record is one JSON object on one line. Producers keep a local spool and ship it to an append-only sink. The sink, and anyone who reads its copy later, can then detect records that were edited, reordered, forked or replayed, or deleted from the middle of a stream. Deleting records from the end leaves a valid shorter stream. To detect that, compare the last `seq` and `h` with a tip you trust independently, such as the sink's copy or a retained checkpoint.

The envelope comes from the shared audit contract in [`frdminc/djbclark-ade#1013`](https://github.com/frdminc/djbclark-ade/issues/1013) and [`frdminc/tendcf#119`](https://github.com/frdminc/tendcf/issues/119). The tendcf `tools/audit_log.py` reference implementation, which is GPL-3.0-or-later and not part of this repository, is the first producer. Other implementations, such as Rust in `sudo-secretspec`, are written against this contract and these vectors.

## Contract layers

A record is valid only if it passes all five layers in order. A rejection names the first layer that fails. Every layer is normative; [`schema.json`](schema.json) covers only the schema layer.

### 1. Parse

Each line is one UTF-8 JSON text ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)), and the parser rejects:

- lines longer than 65536 bytes;
- a UTF-8 byte order mark, any NUL, CR or LF byte inside the line, and invalid UTF-8 (including encoded surrogates);
- duplicate object keys, `NaN`, `Infinity`, and unescaped control characters in strings;
- nesting deeper than 16 levels of objects or arrays (the envelope itself is level 1);
- a top level that is not an object;
- any number token that is not a plain integer: a token must match `0|-?[1-9][0-9]{0,15}` and lie within ±(2^53 - 1). That rules out fractions, exponents, `-0`, leading zeros and longer tokens. Check the token text before converting it, so that a token such as `1.00000000000000001` is rejected rather than rounded to `1`.

### 2. Schema

The record validates against [`schema.json`](schema.json) (JSON Schema 2020-12). In summary:

- exactly the 11 fields `v`, `src`, `host`, `boot_id`, `seq`, `ts`, `mono_ms`, `prev`, `type`, `data` and `h`;
- `v` is `1`;
- `seq` runs from 1 to 2^53 - 1, and `mono_ms` from 0 to 2^53 - 1;
- `ts` is UTC RFC 3339 ending in `Z`, with 0 to 9 fractional digits;
- `prev` and `h` are `sha256:` followed by 64 lowercase hex digits;
- `seq` 1 uses the genesis `prev` (`sha256:` followed by 64 zeros), and no later record does;
- `data` is an object. Its values are strings, integers in ±(2^53 - 1), booleans, or objects, recursively. Arrays, `null` and fractions are not allowed;
- every string, including every key, is at most 256 code points and contains no C0 control character or DEL.
- `src`, `host`, `boot_id`, `ts`, `type`, `prev` and `h` contain printable ASCII only (U+0020 to U+007E). This is checked without anchors, so it does not depend on how a regex engine treats `$` before line terminators such as U+2028.

Validators MUST load `schema.json` from a vendored, lock-verified copy in an offline schema registry with remote retrieval disabled. `$id` (`https://fiefd.com/schemas/append-ledger/v1/schema.json`) is an identifier, not a download location, so an unresolved `$id` or `$ref` MUST fail closed.

### 3. Contract

These rules cannot be expressed in JSON Schema:

- every string and key is in Unicode NFC and contains no lone surrogate (for example, an escaped `\ud800`);
- `ts` names a real calendar date and time (no 30 February);
- no key anywhere in `data` equals one of the following names, compared ASCII case-insensitively: `api_key`, `cmdb`, `cmdb_values`, `command_output`, `content`, `contents`, `env`, `environment`, `goal_file`, `host_specific`, `key_material`, `message`, `output`, `passwd`, `password`, `private_key`, `prompt`, `raw_input`, `reason`, `reason_text`, `secret`, `secrets`, `stderr`, `stdout`, `token`, `typed_text`, `vars`. A ledger records that something happened, never secret values or free text;
- the line is exactly the JCS serialization (see Hash) of the whole record, `h` included. A sink can then compare and deduplicate lines byte for byte, and no two writers produce different bytes for the same record.

### 4. Hash

```text
h = "sha256:" + lowercase_hex( SHA-256( ASCII(prev) || JCS(record without h) ) )
```

`JCS` is the JSON Canonicalization Scheme ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)): object keys are sorted by their UTF-16 code units, there is no whitespace, strings escape only `"`, `\` and control characters, and integers are written in plain decimal. The hash input is the canonical form of the record without `h`. The contract layer separately requires the line itself to be canonical. Compare digests in constant time.

### 5. Chain

A stream is the sequence of records for one (`host`, `src`) pair, read in order:

- the first record has `seq` 1;
- each later record has `seq` equal to the previous record's `seq` plus 1, and `prev` equal to the previous record's `h`;
- `host` and `src` never change within a stream.

`boot_id` may change between records (a reboot), and then `mono_ms` may go down. `ts` does not have to increase. A sink that receives a gap or fork quarantines it rather than discarding it; handling quarantine is outside this contract.

## Producer profiles

v1 fixes the envelope and the value rules for `data`, but not the event vocabulary. Each producer defines a closed profile: its `type` values and, for each type, the exact fields of `data`. Producers SHOULD also run a redaction gate on values, for example rejecting PEM headers and token-shaped strings, as tendcf does. A profile can only narrow v1: every record a profile accepts MUST also be valid v1.

## Worked example

[`vectors/valid/001-genesis-heartbeat.json`](vectors/valid/001-genesis-heartbeat.json) holds one record. Its JCS form without `h` is:

```json
{"boot_id":"00000000-0000-4000-8000-000000000001","data":{"converged":true,"goal_sha256":"sha256:1111111111111111111111111111111111111111111111111111111111111111","projection_sha256":"sha256:2222222222222222222222222222222222222222222222222222222222222222","running_release":"r2026.12.12-1"},"host":"example-host","mono_ms":1000,"prev":"sha256:0000000000000000000000000000000000000000000000000000000000000000","seq":1,"src":"tendcf","ts":"2026-12-12T00:00:00Z","type":"heartbeat","v":1}
```

You can reproduce `h` with standard tools:

```sh
printf '%s%s' 'sha256:0000000000000000000000000000000000000000000000000000000000000000' \
  "$(jq -r '.canonical[0]' vectors/valid/001-genesis-heartbeat.json)" | sha256sum
# 7c45b8a525f647acdf40918aa9c14c3c77c197d2a4e80ac20847aaab92ed82d5  -
```

## Vectors

Each file in `vectors/valid/` and `vectors/invalid/` is a JSON object:

- `description`: what the vector tests;
- `lines`: the wire lines of one stream, in order, as JSON strings, without the trailing LF. A string can hold text a parsed object cannot, such as a byte order mark, a duplicate key or `NaN`;
- `lines_hex` (instead of `lines`): the same, as lowercase hex of the raw bytes, for lines that are not valid UTF-8;
- `canonical` (valid only): the JCS form of each line's record without `h`, so implementations can compare canonicalization separately from hashing;
- `profiles` (valid only, optional): producer profiles that also accept this vector. A producer with a stricter profile runs only the valid vectors tagged with its name, but MUST reject every invalid vector;
- `error` (invalid only): `{"line": <0-based index>, "layer": "parse" | "schema" | "contract" | "hash" | "chain"}`, the first line that fails and the first layer it fails. Every line before it is valid. An implementation MUST reject the stream. It SHOULD reject at the same line and layer, but a stricter profile may reject earlier.

[`tools/check_vectors.py`](../../tools/check_vectors.py) checks every vector against all five layers. The vectors were also cross-checked against the tendcf reference implementation when they were written. Vectors are golden: if an implementation disagrees with one, fix the implementation, or fix the vector in a reviewed PR that explains why.
