"""The wire runners' one judgement of a driver invocation (#167), and the
drivers' one strict reading of a /metrics answer.

Every runner under test/wire/ hands each driver invocation's stdout and exit
status to `judge` (through wire_verdict.sh) and keeps the row it returns.
The runner declares the shape of its driver's passing row (`Shape`): which
one field states the outcome, whether `checks` is a map or a list, and every
other field a row or a check may carry. A row is a pass only when all of
these hold, and nothing is inferred from what else is present:

- the driver exited 0;
- its stdout is UTF-8 and exactly one line holding exactly one JSON object,
  with no duplicate key anywhere and no non-finite number, however written
  (NaN, Infinity, 1e999);
- the object is the requested case (`case`, or the identity fields the runner
  names, e.g. scenario and order), and any `label` is the runner's;
- the declared outcome field states a pass in its own type: `verdict` the
  string "pass", `ok` true, or `status` the integer 0;
- `checks` has the declared form and is not empty. In a map every value is
  `true` or an object with `ok` true; in a list every entry is an object with
  `ok` true and a `check` name of its own, no two the same;
- every other field, of the row and of each check, is declared, so another
  outcome field, an `error` or a failure list under any name is refused. A
  field declared `name:empty` states a failure when it is not empty or 0
  (`failed`, `violations`, `missing`), one declared `name:true` is a map of
  conditions that must all be true (`preconditions`); the rest are
  observations that decide nothing, e.g. `errors` where the driver records
  the proxy's own [error] lines of a refusal it expects.

What an observation holds is not judged: a nested "pass" or "error" there
means nothing. Anything else is a `fail` (a row whose declared outcome is not
a pass, from a nonzero driver) or an `error` (no row, extra output, malformed
JSON, the wrong case, no declared outcome, a status that contradicts the row,
a pass in any other shape).

`judge_stream` applies the same rule to each row of a driver that prints one
row per case and round (control_retirement.py), and `judge_ledger` to a
driver that appends one record per check (udp_reply_identity.py).

CLI (the runners use these through wire_verdict.sh):

  wire_verdict.py judge CASE LABEL RC [SHAPE...] [KEY=VALUE ...] < stdout
      prints the judged row; exit 0 only for a pass. KEY=VALUE pairs replace
      the identity `case=CASE`; KEY:=JSON gives a value that is not a string.
  wire_verdict.py summary < judged rows      one line per row
  wire_verdict.py stream LABEL RC CASES ROUNDS [SHAPE...] < stdout
  wire_verdict.py ledger LABEL RC PHASES [SHAPE...] < appended records
  wire_verdict.py --selftest

SHAPE is any of --outcome verdict|ok|status (default verdict), --checks
map|list (default map), --fields "NAME..." (the row's other fields) and
--details "NAME..." (a check's other fields); a NAME may end in :empty or
:true. Without --fields and --details a row may carry nothing but its
identity, `label`, the outcome, `checks` and an empty `failed`.
"""
import json
import math
import re
import sys


class Malformed(ValueError):
    """Output that is not one well-formed row."""


class MetricsError(ValueError):
    """A /metrics answer that cannot be read as one complete, unambiguous document."""


def loads(text):
    """json.loads that refuses a duplicate key at any depth and a non-finite
    number: the tokens NaN and Infinity, and a literal too large to hold."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise Malformed(f'duplicate key {k!r}')
            out[k] = v
        return out

    def number(c):
        v = float(c)
        if not math.isfinite(v):
            raise Malformed(f'non-finite number {c[:40]}')
        return v
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=number, parse_float=number)
    except Malformed:
        raise
    except (ValueError, RecursionError) as e:
        raise Malformed(f'invalid JSON: {e}') from None


def same(a, b):
    """Equal in value and in JSON type: false is not 0, and 1.0 is not 1."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _is_empty(v):
    return v is None or (type(v) in (list, dict) and not v) or (type(v) is int and v == 0)


def _all_true(v):
    return type(v) is dict and all(x is True for x in v.values())


class Shape:
    """What one runner's driver says when a case passes: the field that
    states the outcome, the form of `checks`, and the other fields a row and
    a check may carry (see the module docstring)."""
    OUTCOMES = ('verdict', 'ok', 'status')

    def __init__(self, outcome='verdict', checks='map', fields='', details=''):
        if outcome not in self.OUTCOMES or checks not in ('map', 'list'):
            raise ValueError(f'no such shape: outcome {outcome!r}, checks {checks!r}')
        self.outcome, self.checks = outcome, checks
        self.fields, self.details = self._names(fields), self._names(details)
        self.fields.setdefault('failed', 'empty')
        if {'label', 'checks', 'driver_rc', *self.OUTCOMES} & set(self.fields) or 'ok' in self.details:
            raise ValueError('a shape declares observations, not the fields the judgement reads')

    @staticmethod
    def _names(text):
        out = {}
        for word in text.split():
            name, _, kind = word.partition(':')
            if not name or kind not in ('', 'empty', 'true') or name in out:
                raise ValueError(f'bad or repeated field declaration {word!r}')
            out[name] = kind
        return out

    def passes(self, row):
        """True or False as the declared outcome field states; None if it is
        absent or holds no outcome a driver states."""
        v = row.get(self.outcome)
        if self.outcome == 'verdict':
            return {'pass': True, 'fail': False, 'error': False}.get(v) if type(v) is str else None
        if self.outcome == 'ok':
            return v if type(v) is bool else None
        return v == 0 if type(v) is int else None


def _undeclared(obj, own, declared, what):
    """Why the fields of `obj` beside `own` do not belong to a pass."""
    out = []
    for k, v in obj.items():
        if k in own:
            continue
        shown = f'{k} = {json.dumps(v)[:200]}'
        if k not in declared:
            out.append(f'undeclared {what} {shown}')
        elif declared[k] == 'empty' and not _is_empty(v):
            out.append(f'{what} {shown}, not empty')
        elif declared[k] == 'true' and not _all_true(v):
            out.append(f'{what} {shown}, not all true')
    return out


def _brief(why, n=8):
    return why[:n] + ([f'and {len(why) - n} more'] if len(why) > n else [])


def check_problems(row, shape):
    """Why `row['checks']` cannot carry a pass."""
    checks, form = row.get('checks'), dict(map=dict, list=list)[shape.checks]
    if checks is None:
        return ['no checks']
    if type(checks) is not form:
        return [f'checks is a {type(checks).__name__}, not the declared {shape.checks}']
    if not checks:
        return ['empty checks: the case states nothing it verified']
    if form is dict:
        named, own = list(checks.items()), ('ok',)
    else:
        named, own = [(c.get('check') if type(c) is dict else None, c) for c in checks], ('ok', 'check')
    out, seen = [], set()
    for name, c in named:
        if type(name) is not str or not name.strip():
            out.append('a check without a name')
        elif name in seen:
            out.append(f'check named twice: {name}')
        else:
            seen.add(name)
        if c is True and form is dict:
            continue
        if type(c) is not dict or c.get('ok') is not True:
            out.append(f'check not ok: {name}')
        else:
            out += [f'{w} (check {name})' for w in _undeclared(c, own, shape.details, 'detail')]
    return _brief(out)


def judge_obj(r, identity, label, rc, shape):
    """The judgement of one parsed row (see the module docstring)."""
    rc = int(rc)
    for k, want in identity.items():
        if k not in r or not same(r[k], want):
            return dict(identity, label=label, verdict='error', driver_rc=rc,
                        error=f'not the requested case: {k}={r.get(k)!r}, want {want!r}')
    if 'label' in r and not same(r['label'], label):
        return dict(identity, label=label, verdict='error', driver_rc=rc,
                    error=f"not the requested case: label={r['label']!r}, want {label!r}")
    passes, stated = shape.passes(r), r.get(shape.outcome)
    own = {*identity, 'label', 'checks', shape.outcome}
    out = dict(r, label=label, driver_rc=rc)

    def error(why):
        out.update(verdict='error', error=why)
        if stated is not None:
            out['driver_verdict'] = stated
        return out
    if passes is None:
        said = [f'{k}: {str(r[k])[:200]}' for k in ('error', 'invalid', 'precondition', 'precondition_failed') if r.get(k)]
        return error('; '.join([f'the driver states no outcome: {shape.outcome} is '
                                + (repr(stated)[:80] if shape.outcome in r else 'absent')] + said))
    if passes:
        why = ([] if rc == 0 else [f'driver status {rc}']) + check_problems(r, shape) \
            + _brief(_undeclared(r, own, shape.fields, 'field'))
        if why:
            return error('a pass contradicted: ' + '; '.join(why))
        out['verdict'] = 'pass'
        return out
    if rc == 0:
        return error('driver status 0 contradicts a row that is not a pass')
    if shape.outcome != 'verdict':
        invalid = stated == 2 or any(r.get(k) for k in ('invalid', 'precondition', 'precondition_failed', 'invalid_reasons'))
        out['verdict'] = 'error' if invalid else 'fail'
    return out


def judge(raw, case, label, rc, identity=None, shape=None):
    """One driver invocation: its whole stdout `raw` (text or bytes) and exit
    status `rc`. `identity` (default {'case': case}) is what the row must say
    it is, `shape` (default Shape()) what a passing row looks like."""
    identity, shape = dict(identity or {'case': case}), shape or Shape()
    rc = int(rc)
    text = raw if isinstance(raw, str) else raw.decode(errors='replace')
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()

    def bad(why):
        return dict(identity, case=case, label=label, verdict='error', error=why, driver_rc=rc, lines=len(lines),
                    raw_head=text[:300])
    try:
        if not isinstance(raw, str):
            raw.decode()
    except UnicodeDecodeError as e:
        return bad(f'not UTF-8: {e}')
    if len(lines) != 1:
        return bad(f'{len(lines)} output lines, want exactly 1 row (watchdog, crash or extra output)')
    try:
        r = loads(lines[0])
    except Malformed as e:
        return bad(str(e))
    if not isinstance(r, dict):
        return bad('the row is not a JSON object')
    out = judge_obj(r, identity, label, rc, shape)
    out.setdefault('case', case)
    return out


def _parse_all(raw):
    try:
        text = raw if isinstance(raw, str) else raw.decode()
    except UnicodeDecodeError as e:
        raise Malformed(f'not UTF-8: {e}') from None
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    out = []
    for i, line in enumerate(lines):
        r = loads(line)
        if not isinstance(r, dict):
            raise Malformed(f'line {i + 1} is not a JSON object')
        out.append(r)
    return out


def judge_stream(raw, label, rc, cases, rounds, shape):
    """A driver that prints exactly one identity line, one
    `scanner_controls_ok` line, one row per round and case in that order,
    then one summary (control_retirement.py).
    (rows judged one by one, overall verdict, why)."""
    rc, rounds = int(rc), int(rounds)
    try:
        recs = _parse_all(raw)
    except Malformed as e:
        return [], 'error', str(e)
    why = []
    wanted = [(c, n) for n in range(rounds) for c in cases if c]
    if not wanted:
        why.append(f'no case and round requested (cases {cases}, rounds {rounds})')
    kinds = ['identity' if set(r) == {'identity'} else 'controls' if set(r) == {'scanner_controls_ok'}
             else 'summary' if set(r) == {'summary'} else 'row' if 'case' in r else 'unknown' for r in recs]
    rows = [r for r, k in zip(recs, kinds) if k == 'row']
    if kinds != ['identity', 'controls'] + ['row'] * len(wanted) + ['summary'] or \
            not same([(r['case'], r.get('round')) for r in rows], wanted):
        n = {k: kinds.count(k) for k in ('identity', 'controls', 'row', 'summary', 'unknown')}
        why.append(f'want one identity line, one scanner control, {len(wanted)} case rows and one summary, in that order; got {n}')
    for r, k in zip(recs, kinds):
        if k == 'controls' and r['scanner_controls_ok'] is not True:
            why.append('scanner controls failed')
        elif k == 'summary':
            pre = sum(1 for x in rows if 'precondition' in x)
            bad = sum(1 for x in rows if 'precondition' not in x and x.get('ok') is not True)
            if not same(r['summary'], dict(violations=bad, precondition_failures=pre)):
                why.append(f"summary {r['summary']} does not reconcile with the rows ({bad} violations, {pre} precondition failures)")
    judged = []
    for c, n in wanted:
        mine = [r for r in rows if same([r['case'], r.get('round')], [c, n])]
        if len(mine) != 1:
            judged.append(dict(case=c, round=n, label=label, verdict='error', error=f'{len(mine)} rows, want 1'))
        else:
            # The stream's status is judged once, below, against all rows.
            judged.append(judge_obj(mine[0], dict(case=c, round=n), label, 0 if shape.passes(mine[0]) else 1, shape))
    notpass = [j for j in judged if j['verdict'] != 'pass']
    if not why and not notpass and rc == 0:
        return judged, 'pass', None
    # A fail only when the stream is whole, some row honestly failed and the
    # driver said so; anything else (a status that contradicts the rows, a
    # missing or extra line) is an error.
    honest_fail = not why and rc != 0 and notpass and all(j['verdict'] == 'fail' for j in notpass)
    if notpass:
        why.append('rows not a pass: ' + ', '.join(
            f"{j['case']}#{j.get('round')}" + (f" ({j['error'][:300]})" if j.get('error') else '') for j in notpass[:10]))
    why.append(f'driver status {rc}')
    return judged, 'fail' if honest_fail else 'error', '; '.join(why)


def judge_ledger(raw, label, rc, phases, shape):
    """The records one udp_reply_identity.py run appended: first the one
    identity, naming exactly the requested phases; checks and preconditions,
    each named and explicitly ok, at least one check of every requested
    phase; observations and a workdir; last the one summary, whose status,
    counts and phases are what the records say. `shape.fields` are the
    identity's other fields, `shape.details` those of the other records. The
    same check may be recorded more than once (one record per probe): every
    record counts, and the summary's counts must match. One row."""
    rc, phases = int(rc), [p for p in phases if p]
    row = dict(case='udp_reply_identity', label=label, driver_rc=rc)
    try:
        recs = _parse_all(raw)
    except Malformed as e:
        return dict(row, verdict='error', error=str(e))
    kinds = [r.get('kind') for r in recs]
    checks = [r for r in recs if r.get('kind') in ('check', 'precondition')]
    row.update(phases=phases, checks=[dict(check=f"{r.get('kind')} {r.get('phase')} {r.get('case')} {r.get('check')}", ok=r.get('ok'))
                                      for r in checks])
    why = []
    if not phases:
        why.append('no phase requested')
    unknown = sorted({str(k) for k in kinds} - {'identity', 'check', 'precondition', 'observation', 'workdir', 'summary'})
    if unknown:
        why.append(f'unknown record kinds {unknown}')
    if kinds[:1] != ['identity'] or kinds.count('identity') != 1 or not same(recs[0].get('phases'), phases):
        why.append(f"{kinds.count('identity')} identity records, want exactly 1, first, naming phases {phases}")
    else:
        why += _undeclared(recs[0], ('kind', 'phases', 'label'), shape.fields, 'field')
    shapes = []
    for r in recs:
        k = r.get('kind')
        if k not in ('check', 'precondition', 'observation'):
            continue
        if any(type(r.get(f)) is not str or not r[f].strip() for f in ('phase', 'case', 'check')):
            shapes.append(f'a {k} without a name (phase, case and check)')
        own = ('kind', 'phase', 'case', 'check') + (() if k == 'observation' else ('ok',))
        # A failed check's details say why it failed; the row is no pass anyway.
        if k == 'observation' or r.get('ok') is True:
            shapes += [f"{w} ({k} {r.get('case')} {r.get('check')})" for w in _undeclared(r, own, shape.details, 'detail')]
        elif r.get('ok') is not False:
            shapes.append(f"{k} {r.get('case')} {r.get('check')} is not ok: {r.get('ok')!r}")
        if k == 'check' and r.get('phase') not in phases:
            shapes.append(f"a check of phase {r.get('phase')!r}, not requested")
    why += _brief(shapes)
    empty = [p for p in phases if not any(k == 'check' and r.get('phase') == p for k, r in zip(kinds, recs))]
    if empty:
        why.append(f'no check of phase {", ".join(empty)}')
    count = dict(passed=sum(1 for r in recs if r.get('kind') == 'check' and r.get('ok') is True),
                 failed=sum(1 for r in recs if r.get('kind') == 'check' and r.get('ok') is not True),
                 invalid=sum(1 for r in recs if r.get('kind') == 'precondition' and r.get('ok') is not True))
    says = 'invalid' if count['invalid'] else 'fail' if count['failed'] else 'pass'
    want = dict(kind='summary', status=says, **count, phases_done=phases, phases_not_run=[])
    if kinds.count('summary') != 1 or kinds[-1] != 'summary':
        why.append(f"{kinds.count('summary')} summary records, want exactly 1, last")
    elif not same(recs[-1], want):
        why.append(f'the summary {recs[-1]} is not what the records say: {want}')
    if not why and (says == 'pass') != (rc == 0):
        why.append(f'driver status {rc} contradicts the summary, {says}')
    if why:
        return dict(row, verdict='error', error='; '.join(why))
    return dict(row, verdict={'pass': 'pass', 'fail': 'fail', 'invalid': 'error'}[says])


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
_NUMBER = re.compile(r'-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?')  # not float()'s inf, nan or 1_0
_LABEL = re.compile(r'\s*([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"\s*(,|$)')


def document(raw):
    """The body of one complete answer `raw` (bytes read to the server's
    close): the status line zl4 writes, `HTTP/1.1 200 OK`, exactly one
    Content-Length header and exactly that many body bytes. MetricsError
    otherwise (another version or status, no or repeated length, truncated
    or extended body)."""
    head, sep, body = raw.partition(b'\r\n\r\n')
    if not sep:
        raise MetricsError('no end of headers')
    lines = head.split(b'\r\n')
    if lines[0] != b'HTTP/1.1 200 OK':
        raise MetricsError(f'status line {lines[0][:60]!r}, want HTTP/1.1 200 OK')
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
        value = float(m.group(3)) if _NUMBER.fullmatch(m.group(3)) else math.nan
        if not math.isfinite(value):
            raise MetricsError(f'line {n} value {m.group(3)!r}')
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

# The shapes the tables' drivers declare: one as plan_wire.sh's, one per
# other outcome field and the list form.
MAP = Shape(fields='errors violations:empty preconditions:true', details='seen missing:empty')
OK_LIST = Shape(outcome='ok', checks='list', details='detail')
STATUS = Shape(outcome='status')
AB = dict(scenario='e', order='AB')


def _row(**kw):
    r = dict(case='c', label='L', verdict='pass', checks=dict(a=True, b=dict(ok=True, seen=1)), failed=[])
    r.update(kw)
    return json.dumps(r)


def _ok(**kw):
    r = dict(scenario='e', order='AB', ok=True, failed=[], checks=[dict(check='x', ok=True, detail=[0]), dict(check='y', ok=True)])
    r.update(kw)
    return json.dumps(r)


def _status(**kw):
    r = dict(case='c', status=0, checks=dict(a=True))
    r.update(kw)
    return json.dumps(r)


def _drop(text, key):
    return json.dumps({k: v for k, v in json.loads(text).items() if k != key})


# (name, raw, rc, want verdict), judged as case c, label L, shape MAP
JUDGE_TABLE = [
    ('pass', _row(), 0, 'pass'),
    ('one newline', _row() + '\n', 0, 'pass'),
    ('bytes', _row().encode(), 0, 'pass'),
    ('status 124', _row(), 124, 'error'),
    ('status 1', _row(), 1, 'error'),
    ('two rows', _row() + '\n' + _row(), 0, 'error'),
    ('fail then pass', _row(verdict='fail') + '\n' + _row(), 0, 'error'),
    ('blank line after', _row() + '\n\n', 0, 'error'),
    ('blank line before', '\n' + _row(), 0, 'error'),
    ('NUL after', _row() + '\n\0', 0, 'error'),
    ('no row', '', 124, 'error'),
    ('no row, status 0', '', 0, 'error'),
    ('not UTF-8', _row(label='@').encode().replace(b'@', b'\xff'), 0, 'error'),
    ('wrong case', _row(case='d'), 0, 'error'),
    ('case in a list', _row(case=['c']), 0, 'error'),
    ('another label', _row(label='M'), 0, 'error'),
    ('no label', _drop(_row(), 'label'), 0, 'pass'),
    ('empty checks', _row(checks={}), 0, 'error'),
    ('no checks', _drop(_row(), 'checks'), 0, 'error'),
    ('checks not a map', _row(checks='all'), 0, 'error'),
    ('checks a list', _row(checks=[dict(check='a', ok=True)]), 0, 'error'),
    ('one check false', _row(checks=dict(a=True, b=False)), 0, 'error'),
    ('one check ok false', _row(checks=dict(a=True, b=dict(ok=False))), 0, 'error'),
    ('check truthy, not true', _row(checks=dict(a=1)), 0, 'error'),
    ('check ok truthy', _row(checks=dict(a=dict(ok=1))), 0, 'error'),
    ('check without ok', _row(checks=dict(a=dict(seen=1))), 0, 'error'),
    ('check without a name', _row(checks={'': True}), 0, 'error'),
    ('check ok with an error', _row(checks=dict(a=dict(ok=True, error='boom'))), 0, 'error'),
    ('check ok with failures', _row(checks=dict(a=dict(ok=True, failures=['x']))), 0, 'error'),
    ('check ok, its failure list empty', _row(checks=dict(a=dict(ok=True, missing=[]))), 0, 'pass'),
    ('check ok, its failure list not empty', _row(checks=dict(a=dict(ok=True, missing=['x']))), 0, 'error'),
    ('nested pass in a fail row', _row(verdict='fail', checks=dict(x=dict(ok=True, verdict='pass'))), 1, 'fail'),
    ('nested pass, no outcome', json.dumps(dict(case='c', checks=dict(x=dict(ok=True, verdict='pass')))), 0, 'error'),
    ('no outcome, only ok', _drop(_row(ok=True), 'verdict'), 0, 'error'),
    ('no outcome, only status', _drop(_row(status=0), 'verdict'), 0, 'error'),
    ('pass plus ok true', _row(ok=True), 0, 'error'),
    ('pass plus ok false', _row(ok=False), 0, 'error'),
    ('pass plus status false', _row(status=False), 0, 'error'),
    ('pass plus error', _row(error='boom'), 0, 'error'),
    ('pass plus error null', _row(error=None), 0, 'error'),
    ('pass plus failed', _row(failed=['b']), 0, 'error'),
    ('failed is false', _row(failed=False), 0, 'error'),
    ('pass with observed errors', _row(errors=['[error] x']), 0, 'pass'),
    ('pass, violations empty', _row(violations=[]), 0, 'pass'),
    ('pass plus violations', _row(violations=['x']), 0, 'error'),
    ('pass plus failures', _row(failures=['x']), 0, 'error'),
    ('pass plus invalid', _row(invalid='x'), 0, 'error'),
    ('pass plus precondition', _row(precondition='x'), 0, 'error'),
    ('pass, preconditions true', _row(preconditions=dict(p=True)), 0, 'pass'),
    ('pass plus precondition false', _row(preconditions=dict(p=False)), 0, 'error'),
    ('pass plus preconditions a list', _row(preconditions=[True]), 0, 'error'),
    ('duplicate key', '{"case": "c", "verdict": "fail", "verdict": "pass", "checks": {"a": true}}', 0, 'error'),
    ('duplicate nested key', '{"case": "c", "verdict": "pass", "checks": {"a": false, "a": true}}', 0, 'error'),
    ('truncated JSON', _row()[:-5], 0, 'error'),
    ('NaN', _row(errors='@').replace('"@"', 'NaN'), 0, 'error'),
    ('1e999', _row(errors='@').replace('"@"', '1e999'), 0, 'error'),
    ('-1e999 nested', _row(errors='@').replace('"@"', '[{"x": -1e999}]'), 0, 'error'),
    ('1e308', _row(errors='@').replace('"@"', '1e308'), 0, 'pass'),
    ('unknown verdict', _row(verdict='passed'), 0, 'error'),
    ('verdict true', _row(verdict=True), 0, 'error'),
    ('verdict in a list', _row(verdict=['pass']), 0, 'error'),
    ('fail row, status 0', _row(verdict='fail', failed=['a']), 0, 'error'),
    ('fail row, status 1', _row(verdict='fail', failed=['a'], checks=dict(a=False)), 1, 'fail'),
    ('a list, not a row', '[1]', 0, 'error'),
    ('nested past the parser', '[' * 200000, 0, 'error'),
]

# (name, raw, rc, identity, shape, want verdict), label ''
SHAPE_TABLE = [
    ('ok row', _ok(), 0, AB, OK_LIST, 'pass'),
    ('ok row, wrong order', _ok(order='BA'), 0, AB, OK_LIST, 'error'),
    ('ok 1', _ok(ok=1), 0, AB, OK_LIST, 'error'),
    ('ok "true"', _ok(ok='true'), 0, AB, OK_LIST, 'error'),
    ('ok row that states only a verdict', _drop(_ok(verdict='pass'), 'ok'), 0, AB, OK_LIST, 'error'),
    ('ok false, status 1', _ok(ok=False), 1, AB, OK_LIST, 'fail'),
    ('ok false, status 0', _ok(ok=False), 0, AB, OK_LIST, 'error'),
    ('ok false, precondition', _ok(ok=False, precondition='x'), 2, AB, OK_LIST, 'error'),
    ('checks a map', _ok(checks=dict(x=True)), 0, AB, OK_LIST, 'error'),
    ('check without a name', _ok(checks=[dict(ok=True)]), 0, AB, OK_LIST, 'error'),
    ('check named by another field', _ok(checks=[dict(name='x', ok=True)]), 0, AB, OK_LIST, 'error'),
    ('check named twice', _ok(checks=[dict(check='x', ok=True), dict(check='x', ok=True)]), 0, AB, OK_LIST, 'error'),
    ('check true', _ok(checks=[True]), 0, AB, OK_LIST, 'error'),
    ('status 0', _status(), 0, dict(case='c'), STATUS, 'pass'),
    ('status false', _status(status=False), 0, dict(case='c'), STATUS, 'error'),
    ('status 0.0', _status(status=0.0), 0, dict(case='c'), STATUS, 'error'),
    ('status "0"', _status(status='0'), 0, dict(case='c'), STATUS, 'error'),
    ('status true, driver 1', _status(status=True), 1, dict(case='c'), STATUS, 'error'),
    ('status 1, driver 1', _status(status=1), 1, dict(case='c'), STATUS, 'fail'),
    ('status 2, driver 2', _status(status=2), 2, dict(case='c'), STATUS, 'error'),
    ('typed identity', _status(width=32), 0, dict(case='c', width=32), STATUS, 'pass'),
    ('typed identity, another value', _status(width=28232), 0, dict(case='c', width=32), STATUS, 'error'),
    ('typed identity, another type', _status(width='32'), 0, dict(case='c', width=32), STATUS, 'error'),
    ('undeclared width', _status(width=32), 0, dict(case='c'), STATUS, 'error'),
    ('no shape declared, plain row', _drop(_row(checks=dict(a=True)), 'label'), 0, dict(case='c'), None, 'pass'),
    ('no shape declared, a detail', _drop(_row(), 'label'), 0, dict(case='c'), None, 'error'),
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
    ('HTTP/1.0', b'HTTP/1.0 200 OK\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 'error'),
    ('200 without a reason', b'HTTP/1.1 200\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 'error'),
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
    ('1e999', 'zl4_x 1e999\n', 'error'),
    ('1_0', 'zl4_x 1_0\n', 'error'),
    ('negative and fractional', 'zl4_x -1\nzl4_y 0.25\nzl4_z 1e-05\n', 'ok'),
    ('infinite', 'zl4_x +Inf\n', 'error'),
    ('infinite label only', 'zl4_x_bucket{le="+Inf"} 1\n', 'ok'),
]


def selftest():
    bad = []

    def expect(name, got, want):
        print(f"{'ok  ' if got == want else 'FAIL'} {name}: {got!r}")
        if got != want:
            bad.append(name)
    for name, raw, rc, want in JUDGE_TABLE:
        expect(f'judge {name}', judge(raw, 'c', 'L', rc, shape=MAP)['verdict'], want)
    for name, raw, rc, ident, shape, want in SHAPE_TABLE:
        expect(f'shape {name}', judge(raw, 'c', '', rc, ident, shape)['verdict'], want)
    for name, kw in (('an outcome among the fields', dict(fields='status')), ('ok among the details', dict(details='ok')),
                     ('an unknown outcome', dict(outcome='result')), ('an unknown kind', dict(fields='x:maybe')),
                     ('a name twice', dict(fields='x x:empty'))):
        try:
            Shape(**kw)
            got = 'taken'
        except ValueError:
            got = 'refused'
        expect(f'shape declares {name}', got, 'refused')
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
    stream = Shape(outcome='ok', fields='end', details='end')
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
            ('stream controls 1', '\n'.join([ident, '{"scanner_controls_ok": 1}', crow(), summ]), 0, 'error'),
            ('stream summary first', '\n'.join([ident, ctl, summ, crow()]), 0, 'error'),
            ('stream summary counts false', '\n'.join([ident, ctl, crow(), summ.replace('0', 'false')]), 0, 'error'),
            ('stream round false', '\n'.join([ident, ctl, crow(rnd=False), summ]), 0, 'error'),
            ('stream row with failures', '\n'.join([ident, ctl, crow(failures=['x']), summ]), 0, 'error'),
            ('stream row states only a verdict', '\n'.join([ident, ctl, _drop(crow(verdict='pass'), 'ok'), summ]), 0, 'error'),
            ('stream truncated', '\n'.join([ident, ctl, crow()[:-3]]), 0, 'error')):
        expect(name, judge_stream(raw, '', rc, ['idle'], 1, stream)[1], want)
    for cases, rounds in ((['idle'], 0), ([''], 1)):
        expect(f'stream of nothing {cases} {rounds}', judge_stream('\n'.join([ident, ctl, summ]), '', 0, cases, rounds, stream)[1], 'error')
    two = '\n'.join([ident, ctl, crow('idle'), crow('held'), crow('idle', 1), crow('held', 1), summ])
    expect('stream of two cases and rounds', judge_stream(two, '', 0, ['idle', 'held'], 2, stream)[1], 'pass')
    expect('stream in another order', judge_stream(two, '', 0, ['held', 'idle'], 2, stream)[1], 'error')
    ledger = Shape(fields='sha256', details='at missing:empty')
    gid = dict(kind='identity', phases=['wire'], sha256='x')
    pre = dict(kind='precondition', phase='identity', case='x', check='kernel', ok=True)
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
            ('ledger check repeated', [gid, rec, rec, dict(summ_ok, passed=2)], 0, 'pass'),
            ('ledger only preconditions', [gid, pre, dict(summ_ok, passed=0)], 0, 'error'),
            ('ledger precondition and check', [gid, pre, rec, summ_ok], 0, 'pass'),
            ('ledger precondition false', [gid, dict(pre, ok=False), rec, dict(summ_ok, status='invalid', invalid=1)], 2, 'error'),
            ('ledger check false, said so', [gid, dict(rec, ok=False, why='x'), dict(summ_ok, status='fail', passed=0, failed=1)], 1, 'fail'),
            ('ledger check ok 1', [gid, dict(rec, ok=1), summ_ok], 0, 'error'),
            ('ledger check with an error', [gid, dict(rec, error='x'), summ_ok], 0, 'error'),
            ('ledger check with a missing reply', [gid, dict(rec, missing=[1]), summ_ok], 0, 'error'),
            ('ledger check without a name', [gid, dict(rec, check=None), summ_ok], 0, 'error'),
            ('ledger check of another phase', [gid, rec, dict(rec, phase='refusal'), dict(summ_ok, passed=2)], 0, 'error'),
            ('ledger summary status false', [gid, rec, dict(summ_ok, status=False)], 0, 'error'),
            ('ledger summary count true', [gid, rec, dict(summ_ok, passed=True)], 0, 'error'),
            ('ledger summary with failures', [gid, rec, dict(summ_ok, failures=['x'])], 0, 'error'),
            ('ledger identity with an error', [dict(gid, error='x'), rec, summ_ok], 0, 'error'),
            ('ledger status 1', [gid, rec, summ_ok], 1, 'error')):
        raw = '\n'.join(json.dumps(r) for r in recs)
        expect(name, judge_ledger(raw, 'L', rc, ['wire'], ledger)['verdict'], want)
    expect('ledger phase without a check', judge_ledger('\n'.join(json.dumps(x) for x in (
        dict(gid, phases=['wire', 'refusal']), rec, dict(summ_ok, phases_done=['wire', 'refusal']))), 'L', 0, ['wire', 'refusal'], ledger)['verdict'], 'error')
    print('selftest', 'FAIL ' + ' | '.join(bad) if bad else 'ok')
    return 1 if bad else 0


def _options(words):
    """The SHAPE options of a command line, and its KEY=VALUE identity."""
    shape, identity, words = {}, {}, list(words)
    while words:
        w = words.pop(0)
        if w.startswith('--'):
            if w[2:] not in ('outcome', 'checks', 'fields', 'details') or w[2:] in shape or not words:
                raise ValueError(f'bad option {w}')
            shape[w[2:]] = words.pop(0)
            continue
        k, eq, v = w.partition('=')
        if not eq or not k:
            raise ValueError(f'bad argument {w!r}')
        if k.endswith(':'):
            k, v = k[:-1], loads(v)
        identity[k] = v
    return Shape(**shape), identity


def main(argv):
    if argv[:1] == ['--selftest']:
        return selftest()
    if argv[:1] == ['judge'] and len(argv) >= 4:
        case, label, rc = argv[1:4]
        shape, ident = _options(argv[4:])
        row = judge(sys.stdin.buffer.read(), case, label, rc, ident or None, shape)
        print(json.dumps(row))
        return 0 if row['verdict'] == 'pass' else 1
    if argv[:1] == ['summary']:
        ok = True
        for line in sys.stdin:
            r = json.loads(line)
            print(summary_line(r))
            ok = ok and r.get('verdict') == 'pass'
        return 0 if ok else 1
    if argv[:1] == ['stream'] and len(argv) >= 5:
        label, rc, cases, rounds = argv[1:5]
        judged, verdict, why = judge_stream(sys.stdin.buffer.read(), label, rc, cases.split(','), int(rounds), _options(argv[5:])[0])
        for j in judged:
            print(summary_line(j), file=sys.stderr)
        print(json.dumps(dict(label=label, verdict=verdict, error=why, driver_rc=int(rc),
                              rows=[(j['case'], j.get('round'), j['verdict']) for j in judged])))
        return 0 if verdict == 'pass' else 1
    if argv[:1] == ['ledger'] and len(argv) >= 4:
        label, rc, phases = argv[1:4]
        row = judge_ledger(sys.stdin.buffer.read(), label, rc, phases.split(','), _options(argv[4:])[0])
        checks = row.pop('checks', None) or []
        row.update(checks_total=len(checks), checks_not_ok=[c['check'] for c in checks if c.get('ok') is not True][:20])
        print(json.dumps(row))
        return 0 if row['verdict'] == 'pass' else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
