# ADR 0003 — The advisory feed is a local file

**Status:** accepted · 2026-08-21

## Context

The natural design is to query NVD, OSV, or a commercial feed at scan time.

## Decision

The feed is a JSON document on disk. There is no network code in this
repository, and there will not be any in the scanner.

## Rationale

A fleet's vulnerability position must be computable on a laptop, on a plane,
during an incident, from files already held. The 24-hour clock does not pause
because an API is rate-limiting, the corporate proxy is blocking, or the vendor
has changed its authentication. A toolchain that requires connectivity to answer
"are we affected?" fails at exactly the moment the question is asked.

Ingesting a real feed is a parser that writes this format. That is deliberately
someone's twenty-line script, not this project's architecture.

## Cost

The feed is as fresh as the last time somebody fetched it, and nothing here
tells you when that was. A production deployment needs a fetch job and a
staleness alarm on the file's own timestamp.
