#!/usr/bin/env python3
"""PhishRadar Feed Generator v1.4. Python 3.9+, standard library only."""
import argparse
import csv
import io
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import re
import sys
import tempfile
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit

VERSION = '1.4'
MASTERS = {'emailsenders.txt':'sender_email','phishingurls.txt':'sender_url','phonenumbers.txt':'phone_number'}
OUTPUTS = ('emaildomains.txt','emaildomainsfeed.txt','emailsendersfeed.txt','phishingdomainsfeed.txt','phishingurlsfeed.txt','phonenumbersfeed.txt')
STATS = 'phishradar-stats.json'
ARTIFACTS = (*OUTPUTS, STATS)
HEADERS = {
 'emaildomains.txt': ['## Source: https://phishradar.org/emaildomains.txt','## This file contains phishing email domains.','##','## If you just need the email domains or emails only, get it here:','## https://phishradar.org/emaildomainsfeed.txt','## https://phishradar.org/emailsendersfeed.txt','##','## PhishRadar is on X --> https://x.com/phishradar','##'],
 'emaildomainsfeed.txt': ['## Source: https://phishradar.org/emaildomainsfeed.txt',"## This file contains phishing email domains' feed.",'##','## PhishRadar is on X --> https://x.com/phishradar','##'],
 'emailsendersfeed.txt': ['## Source: https://phishradar.org/emailsendersfeed.txt',"## This file contains phishing email senders' feed.",'##','## PhishRadar is on X --> https://x.com/phishradar','##'],
 'phishingdomainsfeed.txt': ['## Source: phishradar.org/phishingdomainsfeed.txt',"## This file contains phishing domains' feed.",'##','## PhishRadar is on X --> https://x.com/phishradar','##'],
 'phishingurlsfeed.txt': ['## Source: https://phishradar.org/phishingurlsfeed.txt',"## This file contains phishing links' feed.",'##','## PhishRadar is on X --> https://x.com/phishradar','##'],
 'phonenumbersfeed.txt': ['## Source: https://phishradar.org/phonenumbersfeed.txt',"## This file contains vishing phone numbers' feed.",'##','## PhishRadar is on X --> https://x.com/phishradar','##'],
}
DATE = re.compile(r'\d{4}-\d{1,2}-\d{1,2}\Z')
LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+\Z")
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
# Token boundaries are deliberately conservative. No network lookups or guessed country codes.
MAIL = re.compile(r"(?<![\w.@])([A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+)@([^\s<>()\[\],;:@/]+)")
SHARED = {'gmail.com','googlemail.com','outlook.com','hotmail.com','live.com','yahoo.com','aol.com','icloud.com','mail.com','gmx.com','proton.me','protonmail.com','cdn.discordapp.com','discord.com','docs.google.com','drive.google.com','forms.gle','github.com','github.io','pages.dev','r2.dev','blob.core.windows.net','sharepoint.com','blogspot.com'}


def domain(value):
    value = value.strip().rstrip('.').lower()
    if not value or any(c.isspace() or ord(c)<32 for c in value):
        return None
    try:
        ipaddress.ip_address(value)
        return None  # These are domain feeds, not IP feeds.
    except ValueError:
        pass
    try:
        value = value.encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    if len(value)>253 or '.' not in value or not all(LABEL.fullmatch(x) for x in value.split('.')) or value.split('.')[-1].isdigit():
        return None
    return value


def records(raw, expected, filename, warn):
    # Strip only top-level ## comment records, preserving quoted multiline fields.
    text=raw.decode('utf-8-sig').replace('\r\n','\n').replace('\r','\n')
    # Actual source format uses a leading comment header, not embedded comments.
    lines=text.splitlines(keepends=True)
    while lines and (lines[0].startswith('##') or not lines[0].strip()):
        lines.pop(0)
    # The historical master has a literal empty quoted mailbox (""@domain).
    # Quote that one legacy syntax correctly before strict CSV parsing.
    text=''.join(lines)
    if expected == 'sender_email':
        text=re.sub(r'(?m)^""@([^,\n]+),(?=\d{4}-\d{1,2}-\d{1,2},)',lambda m:'"""""@'+m[1]+'",',text)
    reader=csv.reader(io.StringIO(text, newline=''), strict=True)
    if next(reader,None)!=[expected,'date_added','reason']:
        raise ValueError(f'{filename}: unexpected CSV header')
    for number,row in enumerate(reader,1):
        if not row or not any(x.strip() for x in row): continue
        if row[0].startswith('##'): continue
        if len(row)==3:
            value,date,reason=row
        elif len(row)==1:
            value,date,reason=row[0],'',''
            warn.append(f'{filename} record {number}: metadata missing; indicator retained if valid')
        else:
            positions=[i for i in range(1,len(row)) if DATE.fullmatch(row[i].strip())]
            if len(positions)!=1:
                raise ValueError(f'{filename} record {number}: ambiguous CSV columns; correct master before generation')
            i=positions[0]; value,date,reason=','.join(row[:i]),row[i],','.join(row[i+1:])
        if date.strip():
            try: datetime.strptime(date.strip(),'%Y-%m-%d')
            except ValueError: raise ValueError(f'{filename} record {number}: invalid date')
        yield number,value.strip(),date.strip(),reason


def mailbox(value):
    # Prefer a single explicit mailbox in parentheses/angle brackets when present.
    # An apparent address in the display name is not automatically another sender.
    explicit=re.findall(r'[<(]([^<>()]+)[>)]',value)
    # Some historical display-name records lack a closing parenthesis; use a unique token only.
    scopes=[s for s in explicit if '@' in s]
    scope=scopes[0] if len(scopes)==1 else value
    if len(scopes)>1: return None,None,'ambiguous mailbox'
    candidates=list(MAIL.finditer(scope))
    if len(candidates)!=1 or scope.count('@')!=1:
        # Explicitly redacted or absent local part: preserve only the observed domain.
        m=re.fullmatch(r'(?:\[REDACTED\]|"")?@([^\s@]+)',scope,re.I)
        d=domain(m[1]) if m else None
        return None,d,'missing/redacted or ambiguous mailbox'
    m=candidates[0]; local=m[1]; d=domain(m[2])
    if not d: return None,None,'invalid or single-label domain'
    if not LOCAL.fullmatch(local) or local.startswith('.') or local.endswith('.') or '..' in local or len(local)>64:
        return None,d,'invalid local part'
    return local+'@'+d,d,('explicit mailbox selected over display name' if scope!=value and value.count('@')>1 else None)


URL_SCHEME = re.compile(r'^(?:https?|hxxps?)(?::|\[:\])//', re.I)
REDACTION = re.compile(r'\[redacted\]', re.I)


def strip_url_scheme(value):
    return URL_SCHEME.sub('', value, count=1)


def url_observation(value):
    # Parse locally; never resolve or visit. Retain complete published evidence.
    v=strip_url_scheme(value).replace('[.]','.').replace('[@]','@')
    if not v or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in v) or '\\' in v or v.startswith('/'):
        return None,None
    authority=re.split(r'[/?#]',v,maxsplit=1)[0]
    if REDACTION.search(authority) or '@' in authority: return None,None
    try:
        parsed=urlsplit('//'+v); host=parsed.hostname; _=parsed.port
        if not host: return None,None
        d=domain(host)
        if not d:
            try: ipaddress.ip_address(host)
            except ValueError: return None,None
        return v,d
    except ValueError: return None,None


def url_value(value):
    v,d=url_observation(value)
    if not v: return None,None
    return REDACTION.split(v,maxsplit=1)[0],d


def phone(value):
    if not re.fullmatch(r'\+?[0-9 ()-]+',value): return None
    result=re.sub(r'[ ()-]','',value)
    return result if re.fullmatch(r'\+?[0-9]{3,15}',result) else None


def sorted_unique(items):
    return sorted(set(items))


RECENT_LIMIT = 6


def recent_observation(recent, kind, value, date):
    # Use only successfully extracted public feed values with known dates.
    # Group identical values within each type; retain the latest recorded date.
    if not value or not date:
        return
    day = datetime.strptime(date, '%Y-%m-%d').date().isoformat()
    key = (kind, value)
    if day > recent.get(key, ''):
        recent[key] = day


def recent_items(recent):
    # Stable tie-breaking by type then exact value; no invented intra-day order.
    ordered = sorted(recent.items(), key=lambda item: (item[0][0], item[0][1]))
    ordered.sort(key=lambda item: item[1], reverse=True)
    result = []
    for (kind, value), day in ordered[:RECENT_LIMIT]:
        # Defang public addresses and URLs for display only. Never emit clickable links.
        display = value.replace('[.]', '.').replace('.', '[.]').replace('@', '[@]')
        if kind == 'url':
            display = re.sub(r'^https?://', lambda m: 'hxxps[:]//' if m[0].lower().startswith('https') else 'hxxp[:]//', display, flags=re.I)
            display = re.sub(r'^https?\[:\]//', lambda m: 'hxxps[:]//' if m[0].lower().startswith('https') else 'hxxp[:]//', display, flags=re.I)
        # Keep long URL values bounded on the homepage. Full source remains in search.
        if len(display) > 240:
            display = display[:239] + '…'
        result.append({'type': kind, 'date_added': day, 'display': display})
    return result


def build(root):
    raw={name:(root/name).read_bytes() for name in MASTERS}
    warnings=[]; counts={}; data={f:set() for f in OUTPUTS}; recent={}
    for filename,expected in MASTERS.items():
        count=0
        for number,value,date,reason in records(raw[filename],expected,filename,warnings):
            count+=1
            if filename=='emailsenders.txt':
                address,d,note=mailbox(value)
                if address:
                    data['emailsendersfeed.txt'].add(address)
                    recent_observation(recent, 'email', address, date)
                if d:
                    data['emaildomainsfeed.txt'].add(d)
                    data['emaildomains.txt'].add((d,date,reason))
                if note: warnings.append(f'{filename} record {number}: {note}')
            elif filename=='phishingurls.txt':
                url,d=url_value(value)
                if url:
                    data['phishingurlsfeed.txt'].add(url)
                    recent_observation(recent, 'url', url_observation(value)[0], date)
                else: warnings.append(f'{filename} record {number}: unsupported URL; omitted from derivative feeds')
                if d: data['phishingdomainsfeed.txt'].add(d)
            else:
                number_value=phone(value)
                if number_value:
                    data['phonenumbersfeed.txt'].add(number_value)
                    recent_observation(recent, 'phone', number_value, date)
                else: warnings.append(f'{filename} record {number}: unsupported phone formatting; omitted from feed')
        if count==0: raise ValueError(f'{filename}: no records; refusing unexpected empty source')
        counts[filename]=count
    for f in OUTPUTS:
        if not data[f]: raise ValueError(f'{f}: empty output; refusing unexpected empty feed')
    stamp=datetime.now(timezone(timedelta(hours=8))).isoformat(timespec='seconds')
    outputs={}
    for f in OUTPUTS:
        header=[f'## Last Update: {stamp}',*HEADERS[f]]
        if f in ('emaildomains.txt','emaildomainsfeed.txt','phishingdomainsfeed.txt'):
            header+=['## Derived from reported observations; domain presence alone does not establish malicious ownership.','## Shared providers may appear. Review before using for domain-wide blocking.','##']
        if f=='phishingurlsfeed.txt':
            header+=['## URL indicators omit HTTP/HTTPS schemes and may be partial prefixes.',
                     '## Treat entries as subset (substring) search indicators, NOT exact-match URLs.',
                     '## Normalize candidate URL schemes before comparison; preserve path/query case.',
                     '## Redacted indicators end before the first [Redacted] marker.',
                     '## Review context and hostname boundaries before automated blocking; a match is not a verdict.','##']
        if f=='emaildomains.txt':
            buf=io.StringIO(newline=''); writer=csv.writer(buf,lineterminator='\n'); writer.writerow(['sender_domain','date_added','reason']); writer.writerows(sorted_unique(data[f])); body=buf.getvalue()
        else: body=''.join(v+'\n' for v in sorted_unique(data[f]))
        outputs[f]=('\n'.join(header)+'\n'+body).encode('utf-8')
    shared=sorted(d for d in data['emaildomainsfeed.txt']|data['phishingdomainsfeed.txt'] if any(d==s or d.endswith('.'+s) for s in SHARED))
    sizes={f:len(data[f]) for f in OUTPUTS}
    # Digest only public source bytes, with explicit filenames and boundaries.
    # Counts alone cannot detect a changed observation with identical totals.
    fingerprint=hashlib.sha256()
    for f,b in raw.items():
        fingerprint.update(f.encode('ascii')+b'\0'+hashlib.sha256(b).digest())
    stats={
        'schema_version': 1,
        'recent': recent_items(recent),
        'generated_at': stamp,
        'source_sha256': fingerprint.hexdigest(),
        'observations': {'total':sum(counts.values()),
                         'email':counts['emailsenders.txt'],
                         'url':counts['phishingurls.txt'],
                         'phone':counts['phonenumbers.txt']},
        'unique': {'email_senders':sizes['emailsendersfeed.txt'],
                   'sender_domains':sizes['emaildomainsfeed.txt'],
                   'url_values':sizes['phishingurlsfeed.txt'],
                   'url_hostnames':sizes['phishingdomainsfeed.txt'],
                   'phone_numbers':sizes['phonenumbersfeed.txt']},
    }
    outputs[STATS]=stats_bytes(stats)
    return raw,outputs,counts,sizes,warnings,shared


def stats_bytes(stats):
    return (json.dumps(stats,ensure_ascii=True,indent=2,sort_keys=True)+'\n').encode('utf-8')


def comparable(f,b):
    if f==STATS:
        try:
            obj=json.loads(b)
            stamp=datetime.fromisoformat(obj['generated_at'])
            if stamp.utcoffset()!=timedelta(hours=8) or stamp.isoformat(timespec='seconds')!=obj['generated_at']:
                return None
            # Reject malformed/noncanonical data, duplicate JSON keys, extra formatting.
            if stats_bytes(obj)!=b: return None
            obj['generated_at']=''
            return stats_bytes(obj)
        except (ValueError,UnicodeError,TypeError,KeyError,AttributeError): return None
    first, sep, body = b.partition(b'\n')
    prefix=b'## Last Update: '
    if not sep or not first.startswith(prefix): return None
    try:
        stamp=datetime.fromisoformat(first[len(prefix):].decode('ascii'))
        if stamp.tzinfo is None or stamp.utcoffset()!=timedelta(hours=8): return None
    except (ValueError,UnicodeError): return None
    return body


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent,help='repository root (default: parent of tools/)')
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dry-run',action='store_true',help='validate and preview; write nothing')
    mode.add_argument('--generate',action='store_true',help='rebuild only changed or missing derivatives')
    mode.add_argument('--check',action='store_true',help='verify derivative contents, ignoring generation timestamp')
    args=parser.parse_args(); root=args.root.resolve()
    try:
        for f in (*MASTERS,*ARTIFACTS):
            p=root/f
            if p.is_symlink() or (p.exists() and not p.is_file()): raise ValueError(f'{f}: expected regular file, not symlink')
        raw,outputs,counts,sizes,warnings,shared=build(root)
        print(f'=== PHISHRADAR FEED GENERATOR v{VERSION} ===')
        for f,n in counts.items(): print(f'Master {f}: {n:,} records')
        for f,n in sizes.items(): print(f'Output {f}: {n:,} unique entries')
        for w in warnings: print('WARNING:',w)
        if shared: print('REVIEW: known shared-provider domains retained as observations:', ', '.join(shared))
        print(f'Extraction warnings: {len(warnings)} (master files unchanged)')
        # Compare complete output content except the first, valid SGT timestamp.
        # Unchanged files are not rewritten, preserving their bytes and mtime.
        originals={f:(root/f).read_bytes() if (root/f).exists() else None for f in ARTIFACTS}
        stale=[f for f,b in outputs.items() if originals[f] is None or comparable(f,originals[f])!=comparable(f,b)]
        if args.check:
            print('FeedCheck='+('FAIL: '+', '.join(stale) if stale else 'PASS'))
            return 1 if stale else 0
        for f in ARTIFACTS:
            print(f'{f}: '+('UPDATE' if f in stale else 'UNCHANGED (timestamp retained)'))
        if args.dry_run:
            print(f'DryRun=PASS; {len(stale)} output(s) would change; no files modified'); return 0
        def ensure_stable():
            if any((root/f).read_bytes()!=b for f,b in raw.items()):
                raise ValueError('Master changed during generation; retry after editing completes')
            if any((root/f).is_symlink() or ((root/f).read_bytes() if (root/f).exists() else None)!=originals[f] for f in ARTIFACTS):
                raise ValueError('Output changed during generation; retry after editing completes')
        if stale:
            # Prepare changed files and backups before replacing any of them.
            with tempfile.TemporaryDirectory(prefix='.feedgen-',dir=root) as tmp:
                stage=Path(tmp)
                for f in stale:
                    (stage/f).write_bytes(outputs[f]); (stage/f).chmod(0o644)
                    if originals[f] is not None: (stage/(f+'.original')).write_bytes(originals[f])
                ensure_stable()
                changed=[]
                try:
                    for f in stale:
                        os.replace(stage/f,root/f); changed.append(f)
                except OSError:
                    for f in reversed(changed):
                        if originals[f] is None: (root/f).unlink()
                        else: os.replace(stage/(f+'.original'),root/f)
                    raise
        else:
            ensure_stable()
        print(f'Generation=PASS; {len(stale)} updated, {len(ARTIFACTS)-len(stale)} unchanged; no Git commit or push performed')
        return 0
    except (OSError,UnicodeError,csv.Error,ValueError) as exc:
        print('ERROR:',exc,file=sys.stderr); return 1

if __name__=='__main__': sys.exit(main())
