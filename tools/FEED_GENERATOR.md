# PhishRadar Feed Generator v1.0

Requires Python 3.9+; standard library only. Run from repository root. No network, API, database, GitHub Actions or automatic Git publishing.

```sh
python3 tools/generate_feeds.py --dry-run
python3 tools/generate_feeds.py --generate
python3 tools/generate_feeds.py --check
```

The three master files (`emailsenders.txt`, `phishingurls.txt`, `phonenumbers.txt`) are never rewritten. All six outputs are rebuilt solely from current master contents. Legacy derivative-only entries are intentionally discarded. The included sample outputs were generated against the owner-supplied fresh GitHub ZIP; regenerate on your actual local master files before committing.

- Email feeds: extract one defensible mailbox, preserve local-part case, lower-case and IDNA-encode DNS domains. Prefer an explicitly delimited mailbox over a display-name address. Keep a known domain when the local part is redacted, empty or invalid. Single-label domains and invalid addresses are not emitted as valid email addresses.
- `emaildomains.txt`: retain distinct (domain, date, reason) rows, sorted by domain, date, reason; CSV quoting preserves commas. Other feeds contain sorted unique values, one per line.
- URL feeds: retain original URL spelling (including defanging and observed bare hostnames); derive full hostnames from a local parsing copy only. No URL visits, scheme guessing or query/fragment rewriting. Variable-host templates are not concrete indicators and are omitted with a warning. IP literals may be retained in the URL feed but are not DNS domains.
- Phone feeds: strip supported formatting separators; preserve explicit plus prefix; no inferred country code.
- All headers retain existing source and description lines, with ISO 8601 Singapore generation timestamp. Obsolete no-longer-updated comments removed. Domain feed headers warn that shared/legitimate providers can appear and domain presence does not justify automatic blocking.
- Warnings identify source record positions (1-based after CSV header). Review warnings before committing. Unsupported indicators remain in master files. Known shared-provider warning list is illustrative, not comprehensive.
- Dry run changes nothing. Check compares content ignoring only the valid generation timestamp. Generator rejects malformed headers, unreadable CSV, ambiguous column layouts, invalid dates, and empty inputs/outputs. All output bytes are prepared before replacing files. Replacements are individually atomic, with attempted rollback on ordinary I/O failure; they are not a crash-atomic multi-file transaction. Do not edit concurrently; run `--check` before committing. On interrupted generation rerun with stable masters and verify.

Initial snapshot: 2,404 master observations. Six outputs contain respectively 2,019 domain/date/reason rows, 1,649 domains, 1,988 mailboxes, 227 URL hostnames, 247 URL values and 11 phone values. Nine extraction warnings (five unusable mailbox values, one explicit mailbox selection, one URL missing metadata, two variable-host URL templates). Shared-provider review is separate. No historical reconciliation was performed, by owner instruction. Existing public URL/phone data remain publicly disclosed; this is not a privacy scrubber or proof of maliciousness.

Commit the generator, this guide, modified master files (if any), and the six generated outputs together after reviewing the staged changes. Do not force-push or reset the whole repository. Roll back the specific feed-generator release commit if needed, resolving conflicts with newer data updates rather than discarding them.
