#!/bin/sh
# PhishRadar daily feed updater v1.4 (macOS / Linux)
# Regenerate, validate and stage intelligence only. Never commit or push.
set -eu

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd "$script_dir/.."
root=$(pwd -P)
command -v git >/dev/null 2>&1 || fail 'Git is required.'
command -v python3 >/dev/null 2>&1 || fail 'Python 3 is required.'
repo=$(git rev-parse --show-toplevel 2>/dev/null) || fail 'Not inside a Git repository.'
[ "$(cd "$repo" && pwd -P)" = "$root" ] || fail 'Install this script in the repository tools/ directory.'
[ -f tools/generate_feeds.py ] || fail 'Missing tools/generate_feeds.py (Feed Generator v1.4).'

set -- emailsenders.txt phishingurls.txt phonenumbers.txt \
  emaildomains.txt emaildomainsfeed.txt emailsendersfeed.txt \
  phishingdomainsfeed.txt phishingurlsfeed.txt phonenumbersfeed.txt \
  phishradar-stats.json

# The public statistics JSON is intentionally tracked despite the *.json ignore rule.
git ls-files --error-unmatch -- phishradar-stats.json >/dev/null 2>&1 || fail 'Initial setup: generate statistics and track phishradar-stats.json using the installation instructions.'

# Do not mix this update with an existing staged change (including partial staging).
if ! git diff --cached --quiet --; then
  fail 'The Git index is not clean. Review existing staged changes before running this updater.'
fi
[ -z "$(git ls-files -u)" ] || fail 'Resolve Git conflicts first.'

printf '\n=== PHISHRADAR DAILY FEED UPDATE v1.4 ===\n'
printf '\n[1/4] Generate changed feeds, statistics and recent indicators\n'
python3 tools/generate_feeds.py --root "$root" --generate
printf '\n[2/4] Validate generated feeds, statistics and recent indicators\n'
python3 tools/generate_feeds.py --root "$root" --check

printf '\n[3/4] Check and stage ten intelligence files\n'
# Historical CSV reasons contain intentional source whitespace.
# Keep it unchanged; still check for conflict markers and other whitespace errors.
git -c core.whitespace=-blank-at-eol,-blank-at-eof diff --check -- "$@"
git add -- "$@"
git -c core.whitespace=-blank-at-eol,-blank-at-eof diff --cached --check -- "$@"
# Ensure the files staged are the versions validated, not a partially edited copy.
if ! git diff --quiet -- "$@"; then
  fail 'Intelligence files changed during staging. Review and regenerate before committing.'
fi
printf '\n[4/4] Review staged changes\n'
git --no-pager diff --cached --name-status -- "$@"
git --no-pager diff --cached --stat -- "$@"
if git diff --cached --quiet -- "$@"; then
  printf '\nFeedUpdate=PASS; no intelligence changes to commit.\n'
else
  printf '\nFeedUpdate=PASS\nReview extraction warnings above and staged content before committing.\n'
  printf '%s\n' '  git diff --cached' '  git commit -m "Update PhishRadar intelligence and feeds"' '  git push origin main'
fi
printf '\nNo commit or push performed.\n'
