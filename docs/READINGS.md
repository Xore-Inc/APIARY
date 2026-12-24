# Readings: what a recorded line means

The dashboard shows a recorded line and, beside it, one plain sentence that
says what the line means: "Makes .k executable.", "Tried this user name and
password. The sign-in was refused." That sentence is a *reading*. It is made
in the backend (`backend-service/src/readings.rs`), never in the dashboard.

## Rules

- A reading comes from a **fixed rule** over recorded fields: the event name,
  a command pattern, credentials, protocol facts. No language model writes
  readings.
- **No rule matches, no reading.** The line then stands alone. Nothing is
  guessed from free text.
- Every clause names the **rule** that made it and the **fields** it read, so
  each sentence can be traced back to the record.
- A reading is an **addition**. The line (`detail`) and the full record are
  exactly what they were without it.
- Recorded text is hostile input. A sentence repeats a recorded value only
  when it is short and made of ordinary characters (a host, a path);
  otherwise it says "a file" and the line itself shows the value.
- A sentence says what the visitor did. It does not describe how the system
  answers.

## On the wire

Every event row (`GET /api/v1/events`, and the events of a session) may carry:

```json
"reading": {
  "clauses": [
    {"text": "Makes .k executable.", "rule": "shell.make-executable",
     "fields": ["honeypot.input"], "start": 14, "end": 25}
  ]
}
```

`start` and `end` point into the row's `detail`, counted in UTF-16 code units
(how a browser indexes a string), end exclusive. A clause without them is
about the whole line. The field is absent when no rule matched.

The offsets quote the **decisive part** of a command, the part the sentence
turns on: the address a file is fetched from, the file that is made
executable, started, read or deleted, the directory that is entered, the tool
that is asked for, the word that is decoded (without the quotes around it).
The dashboard marks that part.

Some sentences are about a command as a whole: `uname -a`, a console word such
as `enable`, a search through several directories. Such a clause carries
`"whole_command": true`. Its offsets then span the command, to say which one
of a chain it is about, and the dashboard marks nothing in it: a mark on every
command from end to end would say nothing.

```json
{"text": "Asks for the system name and kernel version.", "rule": "shell.system-info",
 "fields": ["honeypot.input"], "start": 14, "end": 22, "whole_command": true}
```

The items of a timeline (`GET /api/v1/entities/{id}/timeline`, `GET /api/v1/sources/{ip}/timeline`) that stand for
an event whose title is its recorded line carry `recorded: true` and, when a rule matched, the same `reading`; the
offsets then count into `title`. Items titled in our own words (an alert's signature, a captured payload, a fired
canarytoken, an event that has only a kind) have neither.

## Adding a rule

1. Measure first: which lines without a reading are most frequent
   (`cargo run --example readings_coverage < sample.ndjson`, one event
   document per line; it prints counts only).
2. Add the rule in `readings.rs` with a test for what it reads **and** a test
   for a near miss that must stay without a reading.
   A shell rule also says which word is its decisive part, or `None` when the
   sentence is about the command as a whole; test what it points at.
3. Use invented values in tests (documentation addresses such as
   `198.51.100.7`), never captured ones.

## Coverage (2026-12-22)

On a random sample of 10,000 events from the last 14 days, 75.9 % get a
reading. Per sensor type: cowrie 97.9 %, dionaea 67.6 %, multipot 42.8 %,
endlessh and rdp-honeypot 100 %; the web, VPN and industrial sensors have no
rules yet. Much of this share is plain connection events ("Opened a
connection."); the next rules are the request lines of the web and VPN
sensors and the industrial protocols.
