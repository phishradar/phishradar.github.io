# PhishRadar Feed Generator v1.3

Requires Python 3.9+; standard library only. Run from repository root. No network, API, database, GitHub Actions or automatic Git publishing.

```sh
python3 tools/generate_feeds.py --dry-run
python3 tools/generate_feeds.py --generate
python3 tools/generate_feeds.py --check
```

The three master files (`emailsenders.txt`, `phishingurls.txt`, `phonenumbers.txt`) are never rewritten. All six outputs are derived solely from current master contents. Version 1.2 compares complete generated content except the valid first-line Singapore timestamp and writes only changed, missing or invalid-timestamp outputs. Unchanged output files retain their exact bytes, timestamps and modification times. A changed master observation can leave some or all derivative contents unchanged. Legacy derivative-only entries are intentionally discarded. The v1.2 release adds a public aggregate JSON snapshot and a homepage statistics panel; generate using your actual local master files before committing.

- Email feeds: extract one defensible mailbox, preserve local-part case, lower-case and IDNA-encode DNS domains. Prefer an explicitly delimited mailbox over a display-name address. Keep a known domain when the local part is redacted, empty or invalid. Single-label domains and invalid addresses are not emitted as valid email addresses.
- `emaildomains.txt`: retain distinct (domain, date, reason) rows, sorted by domain, date, reason; CSV quoting preserves commas. Other feeds contain sorted unique values, one per line.
- URL feeds: retain original URL spelling (including defanging and observed bare hostnames); derive full hostnames from a local parsing copy only. No URL visits, scheme guessing or query/fragment rewriting. Variable-host templates are not concrete indicators and are omitted with a warning. IP literals may be retained in the URL feed but are not DNS domains.
- Phone feeds: strip supported formatting separators; preserve explicit plus prefix; no inferred country code.
- All headers retain existing source and description lines, with ISO 8601 Singapore timestamp of the last changed generation. Obsolete no-longer-updated comments removed. Domain feed headers warn that shared/legitimate providers can appear and domain presence does not justify automatic blocking.
- Warnings identify source record positions (1-based after CSV header). Review warnings before committing. Unsupported indicators remain in master files. Known shared-provider warning list is illustrative, not comprehensive.
- Dry run changes nothing and reports which outputs would be updated. Check compares content ignoring only the valid generation timestamp. Generator rejects malformed headers, unreadable CSV, ambiguous column layouts, invalid dates, and empty inputs/outputs. All candidate output bytes are prepared before replacing changed files. Replacements are individually atomic, with attempted rollback on ordinary I/O failure; they are not a crash-atomic multi-file transaction. Do not edit concurrently; run `--check` before committing. On interrupted generation rerun with stable masters and verify.

Historical v1.0 reference snapshot: 2,404 master observations. Six outputs contain respectively 2,019 domain/date/reason rows, 1,649 domains, 1,988 mailboxes, 227 URL hostnames, 247 URL values and 11 phone values. Nine extraction warnings (five unusable mailbox values, one explicit mailbox selection, one URL missing metadata, two variable-host URL templates). Shared-provider review is separate. No historical reconciliation was performed, by owner instruction. Existing public URL/phone data remain publicly disclosed; this is not a privacy scrubber or proof of maliciousness.

Install the three tools files in a separate commit. For daily use run `./tools/update_feeds.sh`; it generates, validates and stages only the ten intelligence paths (unchanged paths do not appear in the staged diff). It refuses a nonempty Git index. Review `git diff --cached`, then commit and push manually if needed. No hook is installed. Do not force-push or reset the whole repository. Roll back the specific feed-generator release commit if needed, resolving conflicts with newer data updates rather than discarding them.

## P1: live intelligence statistics

`phishradar-stats.json` is the seventh derivative output. It contains aggregate counts from the same parse as the six feeds, a digest of the three public master files (not individual records), and an ISO 8601 Singapore snapshot generation timestamp. The digest detects changes even when totals are identical. The timestamp and file bytes are retained on no-op runs; missing or invalid JSON is repaired. The six TXT extraction rules and timestamps are unchanged. `--check` now validates all seven outputs.

The homepage fetches this same-origin static JSON once per page load, revalidating its browser cache. Counts are not a real-time stream: they reflect the most recently generated and published snapshot. Missing/invalid JSON hides the counts without breaking search. The dashboard distinguishes historical observations from distinct extracted values, not verified malicious entities.

Initial installation: run `python3 tools/generate_feeds.py --generate` and `--check` before staging. The v2.1.3 `.gitignore` permits the exact path `/phishradar-stats.json` (and `/tools/update_feeds.sh`); track the public JSON normally using `git add -- phishradar-stats.json`. Do not relax the general ignore rule. Thereafter the updater stages it normally alongside the nine TXT paths. Review all staged changes and manually commit/push. The updater refuses to run before the initial JSON is tracked or with any existing staged changes. No hook or service is required.


## P2: recently reported indicators (website v2.2)

The existing statistics JSON now includes an additive `recent` array (schema version 1 remains compatible with the P1 reader). It contains up to six distinct, valid extracted feed values with a known date, across email, URL and phone types. Group by exact extracted value and type, retain the newest `date_added`, order descending by date then ascending type and value for ties. There is no inferred intra-day ordering or recency threshold. Exclude invalid/undated indicators from this display, not from the underlying master files. No raw reasons or new private evidence are published. Values are defanged for display; URLs longer than the display limit are truncated with an ellipsis. They are rendered as text, never as hyperlinks. The full public database remains accessible via search. The optional panel stays hidden for absent/invalid recent data; existing statistics still render if valid. Both panels use the same fetch and existing retry policy. The source fingerprint and no-op comparison remain unchanged; `--check` includes recent values. No new data paths or ignore rules are required. Initial upgrade generates one updated JSON; the six TXT feeds should remain unchanged if the current masters and feeds are synchronized. Daily workflow is unchanged. No automatic commit/push or hook.
