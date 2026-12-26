"""What the health drivers conclude from what they observed (#169, #170).

health_evidence.py and health_turns.py collect observations on the wire: the
backends' own receipts, the kernel's counts and complete /metrics documents.
The rules that turn those into a check live here, free of sockets and clocks,
so each can be shown to fail offline on a bad observation:

    python3 -IB health_judge.py --selftest

Every rule returns the problems it found; an empty answer is a pass.
"""
import socket
import struct
import sys

# The documented series (README, "Health checking"), written out here and not
# read from zl4, so an added or missing one is a finding.
RESULTS = ('pass', 'fail', 'none')
REASONS = ('descriptor', 'source_port', 'send_resource', 'local_other', 'denied')
OUTCOMES = ('pass', 'fail', 'unknown')
PER_LISTENER = ('zl4_listener_fail_open', 'zl4_health_in_flight', 'zl4_health_waiting',
                'zl4_health_oldest_wait_ms', 'zl4_health_turn_wait_max_ms')
PER_FAMILY = ('zl4_health_slot_held', 'zl4_health_slot_checks')

SO_MEMINFO, MEMINFO_VARS, MEMINFO_DROPS = 55, 9, 8


def listener_drops(lsock):
    """SYNs this listening socket refused to queue, by its own count
    (SK_MEMINFO_DROPS): what a silent backend received. Not the namespace's
    ListenDrops, which adds every listener up."""
    raw = lsock.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, 4 * MEMINFO_VARS)
    return struct.unpack(f'{MEMINFO_VARS}I', raw)[MEMINFO_DROPS]


def tcp_counters(text):
    """{name: value} of the Tcp lines of /proc/net/snmp."""
    head, vals = [ln.split()[1:] for ln in text.splitlines() if ln.startswith('Tcp:')]
    return dict(zip(head, map(int, vals)))


def is_health_series(name, labels):
    return name.startswith(('zl4_health_', 'zl4_backend_', 'zl4_listener_fail_open')) or 'server' in labels


def series_problems(series, listeners, families=('ipv4',)):
    """The health series of one document are exactly the documented set for
    the configured servers: none missing, none beyond it, whatever outcomes
    the checks have had. `series`: (name, labels, value) of a document that
    repeats none. `listeners`: [(listener label, [(addr, target), ...])] of
    every listener with checks, `families` the address families they check
    (one check slot each, #171). The two state labels (`result`, `reason` of
    zl4_health_unavailable) each take one value of a fixed list."""
    out = []
    got = {(n, frozenset(lab.items())) for n, lab, _ in series if is_health_series(n, lab)}

    def state(name, label, allowed, lst, i):
        have = [lab.get(label) for n, lab, _ in series
                if n == name and lab.get('listener') == lst and lab.get('server') == str(i)]
        if len(have) != 1 or have[0] not in allowed:
            out.append(f'{name} of {lst} server {i}: {label} {have}, want one of {list(allowed)}')
            return None
        return have[0]
    want = set()

    def add(name, **labels):
        want.add((name, frozenset(labels.items())))
    for lst, servers in listeners:
        for i, (addr, target) in enumerate(servers):
            one = dict(listener=lst, server=str(i))
            result = state('zl4_health_last_result', 'result', RESULTS, lst, i)
            reason = state('zl4_health_unavailable', 'reason', ('none',) + REASONS, lst, i)
            add('zl4_backend_up', **one, addr=addr)
            add('zl4_backend_eligible', **one, addr=addr)
            if result is not None:
                add('zl4_health_last_result', **one, transport='tcp', target=target, result=result)
                if result != 'none':
                    add('zl4_health_last_result_age_ms', **one)
            if reason is not None:
                add('zl4_health_unavailable', **one, reason=reason)
            add('zl4_health_stale', **one)
            add('zl4_health_late_turns', **one)
            for o in OUTCOMES:
                add('zl4_health_checks', **one, outcome=o)
            for r in REASONS:
                add('zl4_health_unissued', **one, reason=r)
        for name in PER_LISTENER:
            add(name, listener=lst)
    for family in families:
        for name in PER_FAMILY:
            add(name, family=family)

    def show(items):
        return sorted(n + str(dict(sorted(lab))) for n, lab in items)[:6]
    if want - got:
        out.append(f'{len(want - got)} missing: {show(want - got)}')
    if got - want:
        out.append(f'{len(got - want)} beyond the configured set: {show(got - want)}')
    return out


def stale_problems(samples, bound, receipts=None, near=60, tol=60):
    """Stale is false up to the documented bound and true past it.

    `samples`: (t0, t1, age_ms, stale) of one server, each from one document
    scraped between t0 and t1 (seconds). Every sample must obey the bound,
    and there must be one within `near` ms on each side of it, so a bound
    that is a little off is seen. `receipts`: when the backend itself
    accepted each check; the age must be the time since the latest (one
    accepted during or just before or after the scrape may be in it or not:
    zl4 has yet to read its answer), within `tol` ms, so the age the bound is
    applied to is the backend's too."""
    out = []
    wrong = [(a, s) for _, _, a, s in samples if s != int(a > bound)]
    if wrong:
        out.append(f'{len(wrong)} of {len(samples)} samples contradict the {bound} ms bound, (age, stale): {wrong[:4]}')
    if not any(bound - near < a <= bound for _, _, a, _ in samples):
        out.append(f'no sample within {near} ms below the bound')
    if not any(bound < a <= bound + near for _, _, a, _ in samples):
        out.append(f'no sample within {near} ms above the bound')
    if receipts is not None:
        off = []
        for t0, t1, a, _ in samples:
            before = [r for r in receipts if r <= t0]
            settled = [r for r in before if r <= t0 - .02]
            maybe = [r for r in receipts if t0 - .02 < r <= t1 + .02]
            if not any(abs(a - (t0 - r) * 1000) <= tol for r in settled[-1:] + maybe):
                off.append((a, round((t0 - before[-1]) * 1000) if before else None))
        if off:
            out.append(f'{len(off)} samples disagree with the backend\'s last receipt, (age, since receipt): {off[:4]}')
    return out


def unaccounted(looks, receipts, bound, late=0.0, clock=.012):
    """One backend's checks against what zl4 said of them: (silent stretches,
    looks that said what cannot be). Seconds throughout.

    `looks`: (asked, answered, stale, age or None, turns counted as unknown), one
    a scrape. `receipts`: when each check reached the backend. No padding of
    `bound`: a stretch is silent for as long as it surely was, from the latest
    the last check or unknown turn can have been to the earliest the next one
    can. Stale is judged by the age in the same document, and the age by the
    receipts: a result is no younger than the last check that had come when the
    scrape was answered, so one that comes during a scrape accuses nobody.
    `late`: how long after a check its result is dated, for a backend that
    answers none. `clock`: how far zl4's coarse clock can be behind."""
    start, end = looks[0][1], looks[-1][0]
    events = [(t, t) for t in receipts] + [(a[0], b[1]) for a, b in zip(looks, looks[1:]) if a[4] != b[4]]
    silent, since = [], start
    for first, last in sorted(events) + [(end, end)]:
        if min(first, end) - since > bound:
            silent.append((round(since - start, 3), round(min(first, end) - since, 3)))
        since = max(since, last)
    false = []
    for asked, answered, stale, age, _ in looks:
        last = max((t for t in receipts if t <= answered), default=None)
        if age is None:
            ok = last is None and stale == 1
        else:
            ok = stale == int(age > bound) and last is not None and asked - age <= last + late + clock
        if not ok:
            false.append((round(asked - start, 3), stale, age, last and round(asked - last, 3)))
    return silent, false


def never_stale_problems(samples, bound):
    """A server whose checks kept being issued: fresh in every sample."""
    bad = [(a, s) for _, _, a, s in samples if s != 0 or a > bound]
    return ([f'stale or past {bound} ms: {bad[:4]}'] if bad else []) + ([] if samples else ['no samples'])


def not_exactly(n, **observed):
    """The observations that are not exactly `n`: a threshold counted by
    every witness."""
    return {k: v for k, v in observed.items() if v != n}


def held_down_problems(before, after, ups, min_unknown=4, reason='source_port'):
    """A DOWN, silent backend whose checks this host could not issue: `up` 0
    in every sample, its last fail kept, every turn since `before` an unknown
    with `reason`, and not one new pass or fail. `before`, `after`: the
    server's evidence at each end of the window."""
    out = []
    if not ups or any(u != 0 for u in ups):
        out.append(f'up in {sum(1 for u in ups if u != 0)} of {len(ups)} samples')
    if after.get('up') != 0 or after.get('result') != 'fail' or after.get('unavailable') != reason:
        out.append(f"up {after.get('up')}, result {after.get('result')}, unavailable {after.get('unavailable')}")
    for o in ('pass', 'fail'):
        if after['checks'].get(o) is None or after['checks'].get(o) != before['checks'].get(o):
            out.append(f"{o} moved from {before['checks'].get(o)} to {after['checks'].get(o)}")
    grew = {r: after['unissued'].get(r, 0) - before['unissued'].get(r, 0) for r in REASONS}
    if grew[reason] < min_unknown or any(v for r, v in grew.items() if r != reason):
        out.append(f'unknown turns by reason grew by {grew}, want only {reason}, at least {min_unknown}')
    return out


def turn_problems(times, t0, end, first_ms, gap_ms):
    """Per target, by its own receipts: the first within `first_ms` of `t0`,
    and no stretch of [t0, end] longer than `gap_ms` without one. `times`:
    {target: [seconds, ...]}. A target with no receipt is always named, so
    no total over the targets can hide it."""
    out = {}
    for i, ts in times.items():
        seen = sorted(t for t in ts if t0 <= t <= end)
        if not seen:
            out[i] = 'no turn'
            continue
        first = round((seen[0] - t0) * 1000)
        pts = [t0] + seen + [end]
        gap = round(max(b - a for a, b in zip(pts, pts[1:])) * 1000)
        if first > first_ms or gap > gap_ms:
            out[i] = dict(first_ms=first, max_gap_ms=gap)
    return out


def fail_count_problems(fails, before, after):
    """Per silent target: zl4's fail count against the SYNs its listener
    dropped, read before and after the scrape. Each check sends one SYN (its
    timeout is below the first retransmission) and at most one is in flight,
    not yet a fail; and each target has failed at least once."""
    return {i: dict(fail=f, syns=(before[i], after[i])) for i, f in fails.items()
            if f is None or f < 1 or not before[i] - 1 <= f <= after[i]}


def fill(offer, held, limit, pause, most=40, looks=20):
    """Not a rule but a setup: data flows until zl4's descriptor table is full
    of what stays. `offer(i)`: flow number `i`, from 1: whether it was served.
    `held()`: descriptors in use. A check's own socket is one of those for a
    moment, so neither a table that is full at one look nor one refused flow
    says that the next will be refused. Goes on until a flow is refused and the
    table is full at each of `looks`, with a `pause` between them, longer than
    a check can last. How many flows were offered; None if `most` did not do."""
    for i in range(1, most + 1):
        if not offer(i):
            for _ in range(looks):
                if held() < limit:
                    break
                pause()
            else:
                return i
    return None


# ---------------------------------------------------------------------------
# offline controls: each rule passes a good observation and fails each bad one
# ---------------------------------------------------------------------------

LST = 'tcp/127.0.0.1:1'
SERVERS = [('127.0.0.1:10', '127.0.0.1:10'), ('127.0.0.1:11', '127.0.0.1:11')]


def _document(results=('pass', 'fail'), reasons=('none', 'source_port')):
    out = [(n, dict(listener=LST), 0) for n in PER_LISTENER] + [(n, dict(family='ipv4'), 1) for n in PER_FAMILY]
    for i, (addr, target) in enumerate(SERVERS):
        one = dict(listener=LST, server=str(i))
        out += [('zl4_backend_up', dict(one, addr=addr), 1), ('zl4_backend_eligible', dict(one, addr=addr), 1),
                ('zl4_health_last_result', dict(one, transport='tcp', target=target, result=results[i]), 1),
                ('zl4_health_unavailable', dict(one, reason=reasons[i]), 1),
                ('zl4_health_stale', dict(one), 0), ('zl4_health_late_turns', dict(one), 0)]
        out += [('zl4_health_last_result_age_ms', dict(one), 5)] if results[i] != 'none' else []
        out += [('zl4_health_checks', dict(one, outcome=o), 0) for o in OUTCOMES]
        out += [('zl4_health_unissued', dict(one, reason=r), 0) for r in REASONS]
    return out + [('zl4_conns_accepted', {}, 3)]


def selftest():
    bad = []

    def expect(name, problems, want_ok):
        ok = not problems
        print(f"{'ok  ' if ok == want_ok else 'FAIL'} {name}: {problems or 'no problem'}")
        if ok != want_ok:
            bad.append(name)
    conf = [(LST, SERVERS)]
    good = _document()
    one = dict(listener=LST, server='0')
    expect('series exact', series_problems(good, conf), True)
    expect('series exact, no result yet', series_problems(_document(results=('none', 'none')), conf), True)
    for name, doc in (
            ('a server beyond the configuration', good + [('zl4_health_stale', dict(listener=LST, server='2'), 0)]),
            ('an extra label value per outcome', good + [('zl4_health_checks', dict(one, outcome='refused'), 1)]),
            ('an unlisted reason', good + [('zl4_health_unissued', dict(one, reason='errno_13'), 1)]),
            ('an extra label', [(n, dict(lab, port='40001') if n == 'zl4_health_stale' else lab, v) for n, lab, v in good]),
            ('both results at once', good + [('zl4_health_last_result', dict(one, transport='tcp', target=SERVERS[0][1], result='fail'), 1)]),
            ('a new health series', good + [('zl4_health_last_errno', dict(one), 1)]),
            ('another listener', good + [('zl4_listener_fail_open', dict(listener='udp/127.0.0.1:2'), 0)]),
            ('a slot of a family that is not checked', good + [('zl4_health_slot_held', dict(family='ipv6'), 1)]),
            ('no slot series', [s for s in good if s[0] != 'zl4_health_slot_checks']),
            ('one series missing', [s for s in good if s[0] != 'zl4_health_late_turns']),
            ('one server missing', [s for s in good if s[1].get('server') != '1']),
            ('the wrong target', [(n, dict(lab, target='127.0.0.1:99') if 'target' in lab else lab, v) for n, lab, v in good]),
            ('a UDP transport', [(n, dict(lab, transport='udp') if 'transport' in lab else lab, v) for n, lab, v in good]),
            ('an age without a result', _document(results=('none', 'fail')) + [('zl4_health_last_result_age_ms', dict(one), 1)]),
            ('empty', [])):
        expect(f'series: {name}', series_problems(doc, conf), False)

    receipts = [9.0, 9.75, 10.0]
    good = [(10 + a / 1000, 10 + a / 1000 + .002, a, int(a > 600)) for a in range(2, 1500, 20)]
    expect('stale at the bound', stale_problems(good, 600, receipts), True)
    expect('stale at the bound, a receipt during the scrape',
           stale_problems([(9.749, 9.752, 1, 0)] + good, 600, receipts), True)
    expect('stale at the bound, a receipt just before the scrape',
           stale_problems([(9.7501, 9.7512, 750, 1)] + good, 600, receipts), True)
    expect('stale: an answer not read 25 ms after its receipt',
           stale_problems([(9.775, 9.777, 775, 1)] + good, 600, receipts), False)
    for name, samples, seen in (
            ('a longer bound', [(t0, t1, a, int(a > 700)) for t0, t1, a, _ in good], receipts),
            ('a shorter bound', [(t0, t1, a, int(a > 560)) for t0, t1, a, _ in good], receipts),
            ('never stale', [(t0, t1, a, 0) for t0, t1, a, _ in good], receipts),
            ('always stale', [(t0, t1, a, 1) for t0, t1, a, _ in good], receipts),
            ('one early sample stale', good[:3] + [(10.05, 10.051, 50, 1)] + good[3:], receipts),
            ('nothing near the bound', [s for s in good if not 500 < s[2] < 700], receipts),
            ('only past the bound', [s for s in good if s[2] > 600], receipts),
            ('an age reset without a receipt', [(t0, t1, a - 400 if a > 1000 else a, int((a - 400 if a > 1000 else a) > 600))
                                                for t0, t1, a, _ in good], receipts),
            ('no receipt at all', good, []),
            ('no samples', [], receipts)):
        expect(f'stale: {name}', stale_problems(samples, 600, seen), False)
    def looks(checks, stale=None, unknown=lambda t: 0, end=4.0, more=()):
        """A look every 50 ms at a backend whose results are dated as its checks came."""
        out = []
        for asked, answered in sorted([(i / 20, i / 20 + .002) for i in range(int(end * 20))] + list(more)):
            age = round(asked - max(t for t in checks if t <= answered), 3)
            out.append((asked, answered, int(age > .72) if stale is None else stale, max(age, 0), unknown(asked)))
        return out

    def both(got):
        return [x for part in got for x in part]
    steady = [-.1 + .3 * i for i in range(15)]
    expect('accounted: a check every 300 ms', both(unaccounted(looks(steady), steady, .72)), True)
    # Unchecked for 2 s, each turn an unknown, and a check during a look.
    starved, during = [-.1, 2.001, 2.3, 2.6, 2.9, 3.2, 3.5, 3.8], [(1.9995, 2.003)]
    turns = looks(starved, unknown=lambda t: int(min(t, 1.9) / .3), more=during)
    expect('accounted: unknown turns, then a check during a look', both(unaccounted(turns, starved, .72)), True)
    slow = [-.1 + .9 * i for i in range(5)]
    for name, seen, came in (
            ('a check every 900 ms, and nothing said', looks(slow, stale=0), slow),
            ('a check every 900 ms, said stale but no unknown', looks(slow), slow),
            ('stale only 200 ms late', [(a, b, int(g > .92), g, u) for a, b, _, g, u in turns], starved),
            ('an age no check explains', [(a, b, 0, min(g, .3), u) for a, b, _, g, u in turns], starved),
            ('unknown turns that stop', looks([-.1], unknown=lambda t: int(min(t, 1.9) / .3)), [-.1]),
            ('no check and no result, not said stale', [(a, b, 0, None, int(a / .3)) for a, b, _, _, _ in turns], [])):
        expect(f'accounted: {name}', both(unaccounted(seen, came, .72)), False)

    expect('issued server fresh', never_stale_problems([(0, 0, 250, 0)], 600), True)
    expect('issued server stale once', never_stale_problems([(0, 0, 250, 0), (0, 0, 601, 1)], 600), False)
    expect('issued server never sampled', never_stale_problems([], 600), False)

    expect('threshold exact', not_exactly(2, receipts=2, metric=2), True)
    expect('threshold one early', not_exactly(2, receipts=1, metric=1), False)
    expect('threshold one late', not_exactly(2, receipts=3, metric=3), False)
    expect('threshold, the metric disagrees with the receipts', not_exactly(2, receipts=1, metric=2), False)
    expect('threshold, a witness missing', not_exactly(2, receipts=2, metric=None), False)

    def ev(up=0, result='fail', why='source_port', p=0, f=5, n=0, other=0):
        return dict(up=up, result=result, unavailable=why, checks={'pass': p, 'fail': f, 'unknown': n},
                    unissued=dict(descriptor=other, source_port=n, send_resource=0, local_other=0))
    expect('held down', held_down_problems(ev(n=2), ev(n=11), [0] * 50), True)
    for name, b, a, ups in (
            ('up in one sample', ev(n=2), ev(n=11), [0] * 49 + [1]),
            ('no samples', ev(n=2), ev(n=11), []),
            ('up at the end', ev(n=2), ev(up=1, n=11), [0]),
            ('an unknown counted as a pass', ev(n=2), ev(result='pass', p=1, n=11), [0]),
            ('an unknown counted as a fail', ev(n=2), ev(f=6, n=11), [0]),
            ('no pressure: the checks were issued', ev(n=0, why='none'), ev(f=14, n=0, why='none'), [0]),
            ('too few unknown turns', ev(n=2), ev(n=3), [0]),
            ('another shortage', ev(n=2), ev(n=11, other=1), [0])):
        expect(f'held down: {name}', held_down_problems(b, a, ups), False)

    turns = {i: [1.0 + i / 1000, 2.2, 3.4] for i in range(320)}
    expect('every target has turns', turn_problems(turns, 0.0, 4.5, 1600, 2600), True)
    for name, t in (
            ('one starved, two turns elsewhere', {**turns, 7: [], 8: turns[8] + [2.8], 9: turns[9] + [2.8]}),
            ('one first turn late', {**turns, 7: [2.0, 3.0]}),
            ('one dropped after its first turn', {**turns, 7: [1.0]}),
            ('a turn before the start only', {**turns, 7: [-0.5]})):
        expect(f'turns: {name}', turn_problems(t, 0.0, 4.5, 1600, 2600), False)
    expect('fails match', fail_count_problems({1: 3, 2: 2}, {1: 3, 2: 3}, {1: 3, 2: 3}), True)
    for name, f, b, a in (
            ('invented', {1: 5}, {1: 3}, {1: 3}), ('lost', {1: 1}, {1: 3}, {1: 3}),
            ('starved', {1: 0}, {1: 0}, {1: 0}), ('no series', {1: None}, {1: 3}, {1: 3})):
        expect(f'fails: {name}', fail_count_problems(f, b, a), False)

    def table(checks):
        """A table with room for 8 flows, and a check's socket at the steps
        `checks`: the flows offered, and whether one more would be refused."""
        flows, step = [0], [0]

        def held():
            step[0] += 1
            return flows[0] + (step[0] in checks)

        def offer(i):
            flows[0] += (served := held() < 8)
            return served
        offered = fill(offer, held, 8, lambda: None)
        return [] if offered and flows[0] == 8 else [f'{offered} offered, {flows[0]} of 8 held']
    expect('fill: no check', table(()), True)
    expect('fill: a check during any one look', [x for at in range(1, 32) for x in table((at,))], True)
    expect('fill: a check at every third look', table(range(1, 99, 3)), True)
    expect('fill: bounded, if every flow is served', [] if fill(lambda i: True, lambda: 8, 8, lambda: None) else ['never full'], False)
    snmp = tcp_counters('Ip: A\nIp: 1\nTcp: ActiveOpens AttemptFails\nTcp: 9 2\nUdp: X\nUdp: 1\n')
    expect('Tcp counters read by name', [] if snmp == dict(ActiveOpens=9, AttemptFails=2) else [snmp], True)
    print('selftest', 'FAIL ' + ' | '.join(bad) if bad else 'ok')
    return 1 if bad else 0


if __name__ == '__main__':
    if sys.argv[1:] != ['--selftest']:
        raise SystemExit(__doc__)
    sys.exit(selftest())
