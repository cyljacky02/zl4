"""The wire runners' one judgement of a driver invocation (#167), and the
drivers' one strict reading of a /metrics answer.

Every runner under test/wire/ hands each driver invocation's stdout and exit
status to `judge` (through wire_verdict.sh) and keeps the row it returns. A
row is a pass only when all of these hold:

- the driver exited 0;
- its stdout is exactly one line holding exactly one JSON object, with no
  duplicate key anywhere and no non-finite number;
- the object is the requested case (`case`, or the identity fields the runner
  names, e.g. scenario and order);
- it claims a pass (`verdict` "pass", `ok` true or `status` 0, every one of
  them that is present) and nothing contradicts it: no `error`, no non-empty
  `failed`, `violations` or `invalid_reasons`, no `invalid`,
  `precondition` or `precondition_failed`, no `preconditions` entry that is
  not true;
- `checks` is a non-empty map or list, and every entry is explicitly ok: the
  value `true`, or an object whose `ok` is `true`. A case that verified
  nothing has no checks and is not a pass; nested "pass" text anywhere else
  in the row means nothing.

Anything else is a `fail` (a well-formed non-pass row from a nonzero driver)
or an `error` (no row, extra output, malformed JSON, the wrong case, a
status that contradicts the row, a pass contradicted by its own fields).

`judge_stream` applies the same rule to each row of a driver that prints one
row per case and round (control_retirement.py), and `judge_ledger` to a
driver that appends one record per check (udp_reply_identity.py).

CLI (the runners use these through wire_verdict.sh):

  wire_verdict.py judge CASE LABEL RC [KEY=VALUE ...] < stdout
      prints the judged row; exit 0 only for a pass. KEY=VALUE pairs replace
      the identity `case=CASE`.
  wire_verdict.py summary < judged rows      one line per row
  wire_verdict.py stream LABEL RC CASES ROUNDS < stdout
  wire_verdict.py ledger LABEL RC PHASES < appended records
  wire_verdict.py --selftest
"""
import json
import math
import re
import sys

VERDICTS = ('pass', 'fail', 'error')


class Malformed(ValueError):
    """Output that is not one well-formed row."""


class MetricsError(ValueError):
    """A /metrics answer that cannot be read as one complete, unambiguous document."""


def loads(text):
    """json.loads that refuses a duplicate key at any depth and NaN/Infinity."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise Malformed(f'duplicate key {k!r}')
            out[k] = v
        return out

    def constant(c):
        raise Malformed(f'non-finite number {c}')
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except Malformed:
        raise
    except ValueError as e:
        raise Malformed(f'invalid JSON: {e}') from None


def _entry_ok(v):
    return v is True or (isinstance(v, dict) and v.get('ok') is True)


def check_problems(row):
    """Why `row['checks']` cannot carry a pass: absent, empty, of another
    type, or with an entry that is not explicitly ok."""
    checks = row.get('checks')
    if isinstance(checks, dict):
        named = list(checks.items())
    elif isinstance(checks, list):
        named = [((c.get('check') or c.get('name') or str(i)) if isinstance(c, dict) else str(i), c)
                 for i, c in enumerate(checks)]
    else:
        return ['no checks' if checks is None else f'checks is a {type(checks).__name__}']
    if not named:
        return ['empty checks: the case states nothing it verified']
    bad = [str(k) for k, v in named if not _entry_ok(v)]
    return [f'check not ok: {", ".join(bad[:8])}{" ..." if len(bad) > 8 else ""}'] if bad else []


def contradictions(row):
    """Top-level fields of `row` that contradict a pass."""
    out = []
    if 'verdict' in row and row['verdict'] != 'pass':
        out.append(f"verdict {row['verdict']!r}")
    if 'ok' in row and row['ok'] is not True:
        out.append(f"ok {row['ok']!r}")
    if 'status' in row and row['status'] not in (0, 'pass'):
        out.append(f"status {row['status']!r}")
    if row.get('error') is not None:
        out.append(f"error {str(row['error'])[:200]!r}")
    for k in ('failed', 'violations', 'invalid_reasons'):
        if k in row and row[k] not in ([], None):
            out.append(f'{k} {str(row[k])[:200]}')
    for k in ('invalid', 'precondition', 'precondition_failed'):
        if row.get(k) is not None:
            out.append(f'{k} {str(row[k])[:200]!r}')
    pre = row.get('preconditions')
    if pre is not None:
        bad = [k for k, v in pre.items() if v is not True] if isinstance(pre, dict) else ['not a map']
        if bad:
            out.append(f'preconditions not met: {bad}')
    return out


def claims_pass(row):
    """True or False from every outcome field present; None if there is none."""
    marks = []
    if 'verdict' in row:
        marks.append(row['verdict'] == 'pass')
    if 'ok' in row:
        marks.append(row['ok'] is True)
    if 'status' in row:
        marks.append(row['status'] in (0, 'pass'))
    return all(marks) if marks else None


def judge_obj(r, identity, label, rc):
    """The judgement of one parsed row (see the module docstring)."""
    rc = int(rc)
    for k, want in identity.items():
        if k not in r or str(r[k]) != str(want):
            return dict(identity, label=label, verdict='error', driver_rc=rc,
                        error=f'not the requested case: {k}={r.get(k)!r}, want {want!r}')
    if 'verdict' in r and r['verdict'] not in VERDICTS:
        return dict(identity, label=label, verdict='error', driver_rc=rc, error=f"unknown verdict {r['verdict']!r}")
    claim = claims_pass(r)
    r = dict(r)
    r.setdefault('label', label)
    r['driver_rc'] = rc
    if claim is None:
        r.update(verdict='error', error='no outcome field (verdict, ok or status)')
        return r
    if claim:
        why = ([] if rc == 0 else [f'driver status {rc}']) + check_problems(r) + contradictions(r)
        if why:
            r['driver_verdict'] = r.get('verdict', 'pass')
            r.update(verdict='error', error='a pass contradicted: ' + '; '.join(why))
        else:
            r['verdict'] = 'pass'
        return r
    if rc == 0:
        r['driver_verdict'] = r.get('verdict')
        r.update(verdict='error', error='driver status 0 contradicts a row that is not a pass')
        return r
    if r.get('verdict') not in ('fail', 'error'):
        invalid = any(r.get(k) is not None for k in ('invalid', 'precondition', 'precondition_failed')) \
            or r.get('status') == 2 or r.get('invalid_reasons')
        r['verdict'] = 'error' if invalid else 'fail'
    return r


def judge(raw, case, label, rc, identity=None):
    """One driver invocation: its whole stdout `raw` and exit status `rc`.
    `identity` (default {'case': case}) is what the row must say it is."""
    identity = dict(identity or {'case': case})
    rc, lines = int(rc), raw.splitlines()

    def bad(why):
        return dict(identity, case=case, label=label, verdict='error', error=why, driver_rc=rc, lines=len(lines),
                    raw_head=raw[:300])
    if len(lines) != 1:
        return bad(f'{len(lines)} output lines, want exactly 1 row (watchdog, crash or extra output)')
    try:
        r = loads(lines[0])
    except Malformed as e:
        return bad(str(e))
    if not isinstance(r, dict):
        return bad('the row is not a JSON object')
    out = judge_obj(r, identity, label, rc)
    out.setdefault('case', case)
    return out


def _parse_all(raw):
    out = []
    for i, line in enumerate(raw.splitlines()):
        r = loads(line)
        if not isinstance(r, dict):
            raise Malformed(f'line {i + 1} is not a JSON object')
        out.append(r)
    return out


def judge_stream(raw, label, rc, cases, rounds):
    """A driver that prints one identity line, one `scanner_controls_ok`
    line, one row per case and round, then one summary (control_retirement.py).
    (rows judged one by one, overall verdict, why)."""
    rc = int(rc)
    try:
        recs = _parse_all(raw)
    except Malformed as e:
        return [], 'error', str(e)
    why = []
    idents = [r for r in recs if set(r) == {'identity'}]
    controls = [r for r in recs if set(r) == {'scanner_controls_ok'}]
    summaries = [r for r in recs if set(r) == {'summary'}]
    rows = [r for r in recs if 'case' in r]
    other = len(recs) - len(idents) - len(controls) - len(summaries) - len(rows)
    if len(idents) != 1 or len(controls) != 1 or len(summaries) != 1 or other:
        why.append(f'{len(idents)} identity, {len(controls)} scanner control, {len(summaries)} summary '
                   f'and {other} unknown lines, want 1, 1, 1 and 0')
    if controls and controls[0]['scanner_controls_ok'] is not True:
        why.append('scanner controls failed')
    judged = []
    for n in range(int(rounds)):
        for c in cases:
            mine = [r for r in rows if r.get('case') == c and r.get('round') == n]
            if len(mine) != 1:
                judged.append(dict(case=c, round=n, label=label, verdict='error', error=f'{len(mine)} rows, want 1'))
            else:
                # The stream's status is judged once, below, against all rows.
                judged.append(judge_obj(mine[0], dict(case=c, round=n), label, 0 if claims_pass(mine[0]) else 1))
    if len(rows) != len(cases) * int(rounds):
        why.append(f'{len(rows)} case rows, want {len(cases) * int(rounds)}')
    if summaries:
        s = summaries[0]['summary']
        pre = sum(1 for r in rows if r.get('precondition') is not None)
        bad = sum(1 for r in rows if r.get('precondition') is None and r.get('ok') is not True)
        if s != dict(violations=bad, precondition_failures=pre):
            why.append(f'summary {s} does not reconcile with the rows ({bad} violations, {pre} precondition failures)')
    notpass = [j for j in judged if j['verdict'] != 'pass']
    if not why and not notpass and rc == 0:
        return judged, 'pass', None
    if notpass:
        why.append('rows not a pass: ' + ', '.join(f"{j['case']}#{j.get('round')}" for j in notpass[:10]))
    why.append(f'driver status {rc}')
    # A fail only when the stream is whole, some row honestly failed and the
    # driver said so; anything else (a status that contradicts the rows, a
    # missing or extra line) is an error.
    honest_fail = len(why) == 2 and rc != 0 and notpass and all(j['verdict'] == 'fail' for j in notpass)
    return judged, 'fail' if honest_fail else 'error', '; '.join(why)


def judge_ledger(raw, label, rc, phases):
    """The records one udp_reply_identity.py run appended: exactly one
    identity naming the requested phases, checks and preconditions (each
    explicitly ok), observations, a workdir and exactly one summary, last,
    whose counts and phases reconcile with the records. One row."""
    rc = int(rc)
    try:
        recs = _parse_all(raw)
    except Malformed as e:
        return dict(case='udp_reply_identity', label=label, verdict='error', driver_rc=rc, error=str(e))
    kinds = [r.get('kind') for r in recs]
    checks = [r for r in recs if r.get('kind') in ('check', 'precondition')]
    summary = [r for r in recs if r.get('kind') == 'summary']
    row = dict(case='udp_reply_identity', label=label, phases=list(phases),
               checks=[dict(check=f"{r.get('kind')} {r.get('phase')} {r.get('case')} {r.get('check')}", ok=r.get('ok'))
                       for r in checks])
    why = []
    unknown = sorted({str(k) for k in kinds} - {'identity', 'check', 'precondition', 'observation', 'workdir', 'summary'})
    if unknown:
        why.append(f'unknown record kinds {unknown}')
    idents = [r for r in recs if r.get('kind') == 'identity']
    if len(idents) != 1 or idents[0].get('phases') != list(phases):
        why.append(f'{len(idents)} identity records, want 1 naming phases {list(phases)}')
    if len(summary) != 1 or kinds[-1:] != ['summary']:
        why.append(f'{len(summary)} summary records, want exactly 1, last')
    else:
        s = summary[0]
        row['status'] = s.get('status')
        want = dict(passed=sum(1 for r in recs if r.get('kind') == 'check' and r.get('ok') is True),
                    failed=sum(1 for r in recs if r.get('kind') == 'check' and r.get('ok') is not True),
                    invalid=sum(1 for r in recs if r.get('kind') == 'precondition' and r.get('ok') is not True))
        got = {k: s.get(k) for k in want}
        if got != want:
            why.append(f'summary counts {got} do not reconcile with the records {want}')
        if s.get('phases_not_run') or s.get('phases_done') != list(phases):
            why.append(f"phases done {s.get('phases_done')}, not run {s.get('phases_not_run')}, want {list(phases)}")
    if why:
        row['error'] = '; '.join(why)
    if 'status' not in row:
        row['status'] = 'unknown'
    return judge_obj(row, dict(case='udp_reply_identity'), label, rc)


def summary_line(r):
    why = r.get('error') or ' '.join(map(str, r.get('failed') or [])) or ''
    ident = r.get('case')
    if 'round' in r:
        ident = f"{ident}#{r['round']}"
    return f"{str(ident):24} {str(r.get('verdict')):6} {str(why)[:300]}"


# ---------------------------------------------------------------------------
# /metrics
# ---------------------------------------------------------------------------

_SAMPLE = re.compile(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)')
_LABEL = re.compile(r'\s*([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"\s*(,|$)')


def document(raw):
    """The body of one complete HTTP/1.x 200 answer `raw` (bytes read to the
    server's close): exactly one Content-Length header and exactly that many
    body bytes. MetricsError otherwise (not 200, no or repeated length,
    truncated or extended body)."""
    head, sep, body = raw.partition(b'\r\n\r\n')
    if not sep:
        raise MetricsError('no end of headers')
    lines = head.split(b'\r\n')
    if not re.match(rb'HTTP/1\.[01] 200 ', lines[0] + b' '):
        raise MetricsError(f'not a 200 status line: {lines[0][:60]!r}')
    lengths = [ln.split(b':', 1)[1].strip() for ln in lines[1:] if ln.split(b':', 1)[0].strip().lower() == b'content-length']
    if len(lengths) != 1:
        raise MetricsError(f'{len(lengths)} Content-Length headers, want 1')
    if not lengths[0].isdigit():
        raise MetricsError(f'Content-Length {lengths[0][:20]!r}')
    if len(body) != int(lengths[0]):
        raise MetricsError(f'body {len(body)} bytes, Content-Length {int(lengths[0])}')
    return body.decode()


def samples(body):
    """{(name, ((label, value), ...) sorted): value} of a /metrics body.
    MetricsError on a line that is not a comment or a sample, a label named
    twice, or a series given twice."""
    out = {}
    for n, line in enumerate(body.splitlines(), 1):
        if not line or line.startswith('#'):
            continue
        m = _SAMPLE.fullmatch(line)
        if not m:
            raise MetricsError(f'line {n} is not a sample: {line[:80]!r}')
        labels, rest = {}, m.group(2) or ''
        while rest:
            lm = _LABEL.match(rest)
            if not lm:
                raise MetricsError(f'line {n} has malformed labels: {line[:80]!r}')
            if lm.group(1) in labels:
                raise MetricsError(f'line {n} names label {lm.group(1)} twice')
            labels[lm.group(1)] = lm.group(2)
            rest = rest[lm.end():]
        try:
            value = float(m.group(3))
        except ValueError:
            raise MetricsError(f'line {n} value {m.group(3)!r}') from None
        if not math.isfinite(value):
            raise MetricsError(f'line {n} value {m.group(3)}')
        key = (m.group(1), tuple(sorted(labels.items())))
        if key in out:
            raise MetricsError(f'duplicate series {m.group(1)}{dict(key[1]) or ""}')
        out[key] = value
    return out


def value(series, name, **labels):
    """The one sample of `name` with exactly `labels`; MetricsError if absent."""
    key = (name, tuple(sorted((k, str(v)) for k, v in labels.items())))
    if key not in series:
        raise MetricsError(f'missing series {name}{labels or ""}')
    return series[key]


def labelled(series, name, **match):
    """{labels dict as sorted tuple: value} of every `name` sample whose
    labels include `match`."""
    want = {k: str(v) for k, v in match.items()}
    return {lab: v for (n, lab), v in series.items() if n == name and want.items() <= dict(lab).items()}


def listeners(series, label='listener'):
    """Every value of the `listener` label in the document."""
    return {dict(lab)[label] for (_, lab) in series if label in dict(lab)}


# ---------------------------------------------------------------------------
# offline controls
# ---------------------------------------------------------------------------

def _row(**kw):
    r = dict(case='c', label='L', verdict='pass', checks=dict(a=True, b=dict(ok=True, seen=1)), failed=[])
    r.update(kw)
    return json.dumps(r)


# (name, raw, rc, identity or None, want verdict)
JUDGE_TABLE = [
    ('pass', _row(), 0, None, 'pass'),
    ('pass, checks a list', _row(checks=[dict(check='a', ok=True)]), 0, None, 'pass'),
    ('ok row, scenario identity', json.dumps(dict(scenario='e', order='AB', ok=True, failed=[],
                                                  checks=[dict(check='x', ok=True)])), 0, dict(scenario='e', order='AB'), 'pass'),
    ('status 124', _row(), 124, None, 'error'),
    ('status 1', _row(), 1, None, 'error'),
    ('two rows', _row() + '\n' + _row(), 0, None, 'error'),
    ('fail then pass', _row(verdict='fail') + '\n' + _row(), 0, None, 'error'),
    ('no row', '', 124, None, 'error'),
    ('no row, status 0', '', 0, None, 'error'),
    ('wrong case', _row(case='d'), 0, None, 'error'),
    ('wrong order', json.dumps(dict(scenario='e', order='BA', ok=True, checks=[dict(check='x', ok=True)])), 0,
     dict(scenario='e', order='AB'), 'error'),
    ('empty checks', _row(checks={}), 0, None, 'error'),
    ('no checks', json.dumps(dict(case='c', verdict='pass')), 0, None, 'error'),
    ('checks not a map', _row(checks='all'), 0, None, 'error'),
    ('one check false', _row(checks=dict(a=True, b=False)), 0, None, 'error'),
    ('one check ok false', _row(checks=dict(a=True, b=dict(ok=False))), 0, None, 'error'),
    ('check truthy, not true', _row(checks=dict(a=1)), 0, None, 'error'),
    ('check without ok', _row(checks=dict(a=dict(seen=1))), 0, None, 'error'),
    ('nested pass in a fail row', _row(verdict='fail', checks=dict(x=dict(ok=True, verdict='pass'))), 1, None, 'fail'),
    ('nested pass, no outcome', json.dumps(dict(case='c', checks=dict(x=dict(ok=True, verdict='pass')))), 0, None, 'error'),
    ('pass plus error', _row(error='boom'), 0, None, 'error'),
    ('pass plus failed', _row(failed=['b']), 0, None, 'error'),
    # `errors` is an observation in several drivers (the proxy's [error]
    # lines a refusal case expects), not an outcome field.
    ('pass with observed errors', _row(errors=['[error] x']), 0, None, 'pass'),
    ('pass plus violations', _row(violations=['x']), 0, None, 'error'),
    ('pass plus invalid', _row(invalid='x'), 0, None, 'error'),
    ('pass plus precondition', _row(precondition='x'), 0, None, 'error'),
    ('pass plus precondition false', _row(preconditions=dict(p=False)), 0, None, 'error'),
    ('pass plus ok false', _row(ok=False), 0, None, 'error'),
    ('ok true, status 1', json.dumps(dict(case='c', ok=True, status=1, checks=dict(a=True))), 0, None, 'error'),
    ('duplicate key', '{"case": "c", "verdict": "fail", "verdict": "pass", "checks": {"a": true}}', 0, None, 'error'),
    ('duplicate nested key', '{"case": "c", "verdict": "pass", "checks": {"a": false, "a": true}}', 0, None, 'error'),
    ('truncated JSON', _row()[:-5], 0, None, 'error'),
    ('NaN', _row().replace('"failed": []', '"x": NaN, "failed": []'), 0, None, 'error'),
    ('unknown verdict', _row(verdict='passed'), 0, None, 'error'),
    ('fail row, status 0', _row(verdict='fail', failed=['a']), 0, None, 'error'),
    ('fail row, status 1', _row(verdict='fail', failed=['a'], checks=dict(a=False)), 1, None, 'fail'),
    ('a list, not a row', '[1]', 0, None, 'error'),
]

METRICS_TABLE = [
    ('complete', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 'ok'),
    ('status only', b'HTTP/1.1 200 OK\r\nContent', 'error'),
    ('truncated body', b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('body past length', b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('no Content-Length', b'HTTP/1.1 200 OK\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('repeated Content-Length', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('conflicting Content-Length', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\ncontent-length: 9\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('not 200', b'HTTP/1.1 503 X\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('empty', b'', 'error'),
]

BODY = ('# TYPE zl4_conns_accepted counter\nzl4_conns_accepted 12\n'
        'zl4_backend_up{listener="tcp/127.0.0.1:7901",server="0",addr="127.0.0.1:1"} 1\n')
SAMPLES_TABLE = [
    ('well-formed', BODY, 'ok'),
    ('duplicate series', BODY + 'zl4_conns_accepted 3\n', 'error'),
    ('duplicate labelled series', BODY + 'zl4_backend_up{addr="127.0.0.1:1",listener="tcp/127.0.0.1:7901",server="0"} 0\n', 'error'),
    ('label named twice', 'zl4_x{a="1",a="2"} 1\n', 'error'),
    ('malformed line', BODY + 'zl4_conns_accepted\n', 'error'),
    ('malformed labels', 'zl4_x{a=1} 1\n', 'error'),
    ('NaN', 'zl4_x NaN\n', 'error'),
    ('infinite', 'zl4_x +Inf\n', 'error'),
    ('infinite label only', 'zl4_x_bucket{le="+Inf"} 1\n', 'ok'),
]


def selftest():
    bad = []

    def expect(name, got, want):
        print(f"{'ok  ' if got == want else 'FAIL'} {name}: {got!r}")
        if got != want:
            bad.append(name)
    for name, raw, rc, ident, want in JUDGE_TABLE:
        expect(f'judge {name}', judge(raw, 'c', 'L', rc, ident)['verdict'], want)
    for name, raw, want in METRICS_TABLE:
        try:
            document(raw)
            got = 'ok'
        except MetricsError:
            got = 'error'
        expect(f'document {name}', got, want)
    for name, body, want in SAMPLES_TABLE:
        try:
            samples(body)
            got = 'ok'
        except MetricsError:
            got = 'error'
        expect(f'samples {name}', got, want)
    s = samples(BODY)
    expect('value present', value(s, 'zl4_conns_accepted'), 12.0)
    try:
        value(s, 'zl4_udp_dropped')
        got = 'read'
    except MetricsError:
        got = 'missing'
    expect('value missing series is an error, never 0', got, 'missing')
    expect('listeners', listeners(s), {'tcp/127.0.0.1:7901'})
    # Streams (control_retirement.py) and ledgers (udp_reply_identity.py).
    ident, ctl, summ = '{"identity": {}}', '{"scanner_controls_ok": true}', '{"summary": {"violations": 0, "precondition_failures": 0}}'

    def crow(case='idle', rnd=0, **kw):
        r = dict(case=case, round=rnd, ok=True, end='clean', checks={'end clean': dict(ok=True, end='clean')})
        r.update(kw)
        return json.dumps(r)
    for name, raw, rc, want in (
            ('stream pass', '\n'.join([ident, ctl, crow(), summ]), 0, 'pass'),
            ('stream row missing', '\n'.join([ident, ctl, summ]), 0, 'error'),
            ('stream row twice', '\n'.join([ident, ctl, crow(), crow(), summ]), 0, 'error'),
            ('stream no summary', '\n'.join([ident, ctl, crow()]), 0, 'error'),
            ('stream row not ok, status 0', '\n'.join([ident, ctl, crow(ok=False), summ]), 0, 'error'),
            ('stream row not ok, status 1', '\n'.join([ident, ctl, crow(ok=False, checks={'end clean': dict(ok=False)}),
                                                       summ.replace('"violations": 0', '"violations": 1')]), 1, 'fail'),
            ('stream row without checks', '\n'.join([ident, ctl, json.dumps(dict(case='idle', round=0, ok=True)), summ]), 0, 'error'),
            ('stream status 124', '\n'.join([ident, ctl, crow(), summ]), 124, 'error'),
            ('stream controls failed', '\n'.join([ident, '{"scanner_controls_ok": false}', crow(), summ]), 0, 'error'),
            ('stream truncated', '\n'.join([ident, ctl, crow()[:-3]]), 0, 'error')):
        expect(f'stream {name}', judge_stream(raw, 'L', rc, ['idle'], 1)[1], want)
    gid = dict(kind='identity', phases=['wire'])
    rec = dict(kind='check', phase='wire', case='x', check='y', ok=True)
    summ_ok = dict(kind='summary', status='pass', passed=1, failed=0, invalid=0, phases_done=['wire'], phases_not_run=[])
    for name, recs, rc, want in (
            ('ledger pass', [gid, rec, summ_ok], 0, 'pass'),
            ('ledger no checks', [gid, dict(summ_ok, passed=0)], 0, 'error'),
            ('ledger check false', [gid, dict(rec, ok=False), summ_ok], 0, 'error'),
            ('ledger counts disagree', [gid, rec, dict(summ_ok, passed=2)], 0, 'error'),
            ('ledger two summaries', [gid, rec, summ_ok, summ_ok], 0, 'error'),
            ('ledger no summary', [gid, rec], 0, 'error'),
            ('ledger phase not run', [gid, rec, dict(summ_ok, phases_done=[])], 0, 'error'),
            ('ledger no identity', [rec, summ_ok], 0, 'error'),
            ('ledger other phases', [dict(gid, phases=['wire', 'pressure']), rec, summ_ok], 0, 'error'),
            ('ledger status 1', [gid, rec, summ_ok], 1, 'error')):
        raw = '\n'.join(json.dumps(r) for r in recs)
        expect(f'ledger {name}', judge_ledger(raw, 'L', rc, ['wire'])['verdict'], want)
    print('selftest', 'FAIL ' + ' | '.join(bad) if bad else 'ok')
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ['--selftest']:
        return selftest()
    if argv[:1] == ['judge'] and len(argv) >= 4:
        case, label, rc = argv[1:4]
        ident = dict(kv.split('=', 1) for kv in argv[4:]) or None
        row = judge(sys.stdin.read(), case, label, rc, ident)
        print(json.dumps(row, default=str))
        return 0 if row['verdict'] == 'pass' else 1
    if argv[:1] == ['summary']:
        ok = True
        for line in sys.stdin:
            r = json.loads(line)
            print(summary_line(r))
            ok = ok and r.get('verdict') == 'pass'
        return 0 if ok else 1
    if argv[:1] == ['stream'] and len(argv) == 5:
        label, rc, cases, rounds = argv[1:5]
        judged, verdict, why = judge_stream(sys.stdin.read(), label, rc, cases.split(','), int(rounds))
        for j in judged:
            print(summary_line(j), file=sys.stderr)
        print(json.dumps(dict(label=label, verdict=verdict, error=why, driver_rc=int(rc),
                              rows=[(j['case'], j.get('round'), j['verdict']) for j in judged])))
        return 0 if verdict == 'pass' else 1
    if argv[:1] == ['ledger'] and len(argv) == 4:
        label, rc, phases = argv[1:4]
        row = judge_ledger(sys.stdin.read(), label, rc, phases.split(','))
        checks = row.pop('checks', None) or []
        row.update(checks_total=len(checks), checks_not_ok=[c['check'] for c in checks if c.get('ok') is not True][:20])
        print(json.dumps(row, default=str))
        return 0 if row['verdict'] == 'pass' else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
