"""Check and summarize the archived sitting, including red controls. Not a release gate."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

if not __debug__:
    raise SystemExit('enable assertions')
root = Path(__file__).resolve().parent
boot = '6.18.68-061868-generic'
main = '77d1c36'
builds = {}
for line in (root/'build.log').read_text().splitlines():
    if line.endswith('/zl4') or line.endswith('/nginx'):
        digest, file = line.split()
        builds['nginx' if file.endswith('/nginx') else file.split('/')[0]] = digest
assert set(builds) == {main, '91636a3', 'nginx', 'packed', 'groups', 'budget', 'total', 'compact', 'checked'}
for row in (root/'guest.log').read_text().splitlines()[:8]:
    digest, filename = row.split()
    assert sha256((root/filename).read_bytes()).hexdigest() == digest


counts = dict(ports=6, order=8, checked=2, inherit=4, packing=6, nat=2, reference=32,
              isolation=16, budget=8, two=4, compact=5, packed=9, compare=4,
              deeper=12, timing=12, cost=18)
counts['default-send'] = 6
profiles_health = ('freshness','rotating','free-2','free-3')
counts.update({name:8 for name in profiles_health})
health_log=(root/'health.log').read_text().splitlines()
assert health_log[0]==boot and health_log[2].split()[0]==builds['91636a3']
for line in health_log[-2:]:
    digest, filename=line.split()
    assert sha256((root/filename).read_bytes()).hexdigest()==digest
assert {p.stem for p in root.glob('*.jsonl')} == set(counts)
records = {}
for name, n in counts.items():
    records[name] = rows = list(map(json.loads,(root/(name+'.jsonl')).read_text().splitlines()))
    assert len(rows) == n
    for r in rows:
        assert r['kernel'] == boot
        if name in profiles_health:
            assert r['sha']==health_log[4 if name=='rotating' else 2].split()[0]
        elif 'sha' in r:
            assert r['sha'] == builds[r.get('build',r.get('mode'))]
print('rows', sum(counts.values()), 'including individual reply sizes, NOT independent repetitions')

for name in profiles_health:
    runs=records[name]
    assert {(r['width'],r['order'],r['phase']) for r in runs}=={
        (w,o,p) for w in (36,28232) for o in ('AB','BA') for p in ('probe','gap')}
    outcomes=Counter()
    for r in runs:
        free=r.get('free',1)
        assert free=={'free-2':2,'free-3':3}.get(name,1)
        assert min(r['warm'].values())>=2 and not r['healthy']['downs']
        assert r['outage']['elapsed_ms']>=1600 and r['relief']['elapsed_ms']>=1300
        assert r['before']['udp_sessions_active']==r['before']['udp_packets_up']==31
        assert r['original'][0]=='B' and not r['before']['udp_sessions_moved']
        assert r['relief']['downs']==r['recovery']['ups']==1 and r['recovery']['downs']==1
        assert len(r['transitions'])==2 and all('127.0.0.1:62002' in s for s in r['transitions'])
        assert (' is DOWN' in r['transitions'][0] and ' is UP' in r['transitions'][1])
        assert r['issued_ms']<10 if r['phase']=='probe' else 135<=r['issued_ms']<200
        a,b=(r['outage']['probes'][k] for k in 'AB')
        if name=='freshness':
            assert (a,b)==((6,0) if r['order']=='AB' else (0,6))
        elif name=='rotating':
            assert (a,b)==(3,3)
        else:
            assert (a,b)==(6,6)
        assert r['outage']['downs']==int(b>0) and r['monitored']==('B' if b else 'A')
        path=r['during'][0] if r['during'] else 'miss'
        recovered=r['after'][0] if r['after'] else 'miss'
        outcomes[r['phase'],path,recovered]+=1
        assert r['interim']['udp_sessions_moved']==int(b>0)
        assert r['final']['udp_sessions_moved']==1 and r['final']['udp_packets_up']==33
        assert not any(r['final'][k] for k in ('udp_dropped','conns_rejected','sq_full','cq_overflow'))
        if not b:
            assert r['during']==r['original'] and recovered=='A'
        elif path=='miss':
            assert recovered=='miss' and r['final']['io_errors']>=1
        else:
            assert path=='A' and r['after']==r['during']
    if name=='freshness':
        assert outcomes=={('gap','A','A'):2,('gap','B','A'):2,('probe','B','A'):2,('probe','miss','miss'):2}
    else:
        assert outcomes=={('gap','A','A'):4, ('probe','A','A') if name=='free-3' else ('probe','miss','miss'):4}
    print('health',name,sorted(outcomes.items()))

for name in ('ports','checked','order'):
    profiles = Counter()
    for r in records[name]:
        m, w = r['mode'], r['width']
        lo = {32:40000,28232:32768}[w]
        if m == 'plain':
            assert r['connect_errno']==11 and r['before'][1]==0 and r['retry_errno']==0 and r['after'][1]==lo
            profiles[m,w,False]+=1
            continue
        assert r['exit']==0 and sum(r['backend_counts'])==w-1 and min(r['backend_counts'])>0
        assert r['warm']['udp_sessions_active']==r['warm']['udp_sessions_opened']==r['warm']['udp_packets_up']==w-1
        first, second, third, old = r['events']
        fresh = second['phase']=='fresh'
        profiles[m,w,fresh]+=1
        assert first['phase']=='full' and first['route'] is None
        assert {second['phase'],third['phase']}=={'fresh','released_retry'}
        assert old['phase']=='old' and old['route'] and third['route'] is None
        success = m=='checked' or fresh
        assert bool(second['route']) == success
        if success:
            assert second['route'][1]==lo
        c=first['counters']
        assert c['udp_sessions_active']==c['udp_sessions_opened']==c['udp_packets_up']==w-int(m=='checked')
        assert c['conns_rejected']==c['udp_dropped']==int(m=='checked')
        assert old['counters']['udp_sessions_active']==w+int(m!='checked')
        assert all(not e['counters'][k] for e in r['events'] for k in ('sq_full','cq_overflow','connect_failed'))
        if name=='order':
            for event in (second,third,old):
                peers=event['freed_port_peers']
                assert len(peers)==1 and (peers[0]!='00000000:0000')==success
    modes={'ports':['plain',main,'91636a3'],'checked':['checked'],'order':[main,'checked']}[name]
    assert profiles==Counter((m,w,b) for m in modes for w in (32,28232) for b in ([True,False] if name=='order' else [False]))
print('32 and 28232 ports: EAGAIN; unchecked retry grabs port with no peer; checked or fresh-first recovers')

for r in records['inherit']:
    assert (r['accepting'],r['after'])=={'close':(1,'echo'),'shutdown':(0,111)}[r['action']]
assert Counter(r['action'] for r in records['inherit'])=={'close':2,'shutdown':2}
for r in records['nat']:
    assert (r['same'],r['after_bad_plan_on_A'],r['fresh_on_B'],r['B_still_pinned'],r['latest_on_A'])==(128,16,32,32,16)
    assert r['old_B_reached_A_after_B_close']==[] and r['reply_sizes']==[0,1,4096,4097,8192,65507]
print('NAT both runs: old 128 A, new 32 B, still 32 B on rollback, 0/32 observed at A after B closed')
packing={}
for r in records['packing']:
    n=sum(r['counts'])
    assert r['clients']==192 and r['exact_replies']==2*n
    packing[r['kind'],r['shape']]=(n,r['ports'])
assert packing=={('connected',k):(64,64) for k in ('one','four','skew')} | {('pool','one'):(64,64),('pool','four'):(192,48),('pool','skew'):(83,64)}
print('live opaque mappings and local ports',packing)
refs=Counter()
for r in records['reference']:
    if r['case']=='reply':
        n=r['n']; refs[r['kind'],r['size'],n]+=1
        assert r['got']==(n if n<=r['size'] else (4096 if r['kind']=='nginx' else None))
    else:
        m=r['mode']; refs[m]+=1
        assert len(r['before'])==len(r['after'])==32 and len(r['fresh'])==8
        assert all(a[0]==0 and b[0]==int(m=='change') and (a==b)==(m=='steady') for a,b in zip(r['before'],r['after']))
        assert set(r['fresh'])=={int(m=='change')}
expected=Counter((k,s,n) for k in ('nginx','main') for s in (4096,65536) for n in (0,1,4095,4096,4097,8192,65507))
assert refs==expected+Counter(steady=1,same=1,change=2)
print('NGINX: 3 prefixes at 4 KiB, none at 64 KiB; no-op HUP preserved 0/32 upstream tuples')

for name in ('isolation','budget','two','compact','packed','compare','default-send','deeper','timing'):
    summary=defaultdict(list)
    for r in records[name]:
        b,n,idle = r['build'],r['count'],r['idle']
        tags=r['seen']; got=len(tags)
        assert tags==sorted(set(tags)) and set(tags)<=set(range(n)) and not r['qdisc_drops']
        assert set(r['rtt_ms'])=={'tcp','udp'} and min(r['rtt_ms'].values())>0
        if b!='nginx':
            f=r['final']
            assert not any(f[k] for k in ('io_errors','sq_full','cq_overflow','bufs_held','bundle_desync'))
            assert not f.get('spill_held',0) and f['udp_packets_down']==got+2
            if b!='groups':
                assert f['udp_dropped']==n-got
        if name=='timing':
            received=[r['by_ms'][str(k)] for k in (100,500,1000,2000,3000)]
            assert received==sorted(received) and received[-1]<=got and 49<=received[1]<=52
        key=(b,n,idle,r.get('size',1200),r.get('tune',False))
        summary[key].append((got,r['rtt_ms']['tcp'],r['rtt_ms']['udp']))
    for key, obs in summary.items():
        print(name,*key, 'receipts, sparse TCP/UDP ms',obs)
assert [len(r['seen']) for r in records['isolation']]==[67,50,51,67,51,47,47,51,33,33,33,33,67,67,67,67]
assert [len(r['seen']) for r in records['two']]==[99,53,53,99]
assert [len(r['seen']) for r in records['compact']]==[99,67,99,101,21]
assert [len(r['seen']) for r in records['packed']]==[99]*4+[51]*4+[106]
assert [len(r['seen']) for r in records['compare']]==[5,99,99,5]
assert all(len(r['seen'])==99 for r in records['default-send'])
for name in ('deeper','timing'):
    for r in records[name]:
        n,b=r['count'],r['build']
        assert n in (275,323) and r['two'] and r['size']==1200
        assert r['stock_send']!=r.get('tune',False)
        assert len(r['seen'])==({main:n,'packed':min(n,288),'nginx':187}[b] if r['stock_send'] else n)
        if b==main and r['stock_send']:
            assert min(r['rtt_ms'].values())>800
        else:
            assert max(r['rtt_ms'].values())<1
print('timing: received by 500 ms', [r['by_ms']['500'] for r in records['timing']])
cost=defaultdict(list)
for r in records['cost']:
    assert r['total']==49200 and r['measured']==48000
    cost[r['build'],r['size']].append((r['user']+r['system'])*1e6/r['total'])
assert len(cost)==6 and all(len(a)==3 for a in cost.values())
for k,v in sorted(cost.items()):
    print(k,'child CPU us/exchange min median max',*[round(x,3) for x in (min(v),median(v),max(v))])
