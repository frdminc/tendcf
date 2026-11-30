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
{{HOST}}
```

Keys listed in the goal the host had accepted before this change:

```text
{{TRUST}}
```

## 2. The site's declaration before the change — INVENTED (`services.yml`)

```text
{{PRIVATE_BEFORE}}
```

## 3. The recipe the site started to import — INVENTED (`services.yml`, namespace `shared`)

```text
{{RECIPE}}
```

Pin recorded by the site (`site.lock` entry):

```json
{{LOCK}}
```

## 4. First attempt to compile with the recipe — TOOL OUTPUT

```text
{{CONFLICT}}
```

## 5. The site's declaration after an edit — INVENTED (`services.yml`)

```text
{{PRIVATE_AFTER}}
```

Messages from the second compile (TOOL OUTPUT):

```text
{{PROPOSED_STDERR}}
```

## 6. Difference between the accepted goal and the new one — TOOL OUTPUT

```json
{{DIFF}}
```

## 7. An approval record signed with this key — ASSEMBLED, then given to tendcf

```text
{{REFUSED_BY}}
```

What tendcf's approval code returned (TOOL OUTPUT):

```json
{{REFUSED}}
```

## 8. A second approval record — ASSEMBLED (signature omitted here)

```json
{{RECORD}}
```

What tendcf's approval code returned (TOOL OUTPUT):

```json
{{RESULT}}
```

## 9. Audit log entry — ASSEMBLED with tendcf's log format

```json
{{AUDIT}}
```

## 10. Observations from the host — INVENTED (no device ran)

For this exercise, read these as what the host's agent reported later.

```yaml
{{ROWS}}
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
