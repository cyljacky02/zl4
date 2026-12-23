import json,sys,collections
rows=[json.loads(l) for l in open(sys.argv[1])]
g=collections.defaultdict(list)
for r in rows:
    if 'invalid' in r and 'scenario' not in r: g[('INVALID',)].append(r); continue
    key=(r['scenario'],r['geometry'][:3],r.get('burst'),'paced' if r['paced'] else '', r.get('first') or '', r.get('waiters') or '', ('stream%sx%s'%(int(r['rate']),r['batch'])) if r.get('stream') else '', 'free%d'%r['free'], 'win%s'%r['window_s'])
    g[key].append(r)
print('case | build | rows ok/n | quiet before relief | oldest eligible age ms (max) | aggregate before relief | parked (buf_exhausted) | loop turns | kernel drops busy')
for k,v in sorted(g.items(), key=lambda kv: str(kv[0])):
    if k[0]=='INVALID': print('INVALID',len(v),[x['invalid'][:80] for x in v]); continue
    for build in sorted({r['version'].split('(', 1)[1].split(')', 1)[0] for r in v}):
        rs=[r for r in v if f'({build})' in r['version']]
        ok=sum(not r['violations'] and 'invalid' not in r and r.get('exit') == 0 for r in rs)
        def q(r):
            br=r['before_relief']; off=r.get('offered',{})
            return '%d/%d'%(sum(br[n] for n in br if n!='long'), sum(off.get(n,0) for n in br if n!='long'))
        print(' '.join(map(str,k)),'|',build,'|',f'{ok}/{len(rs)}','|',','.join(q(r) for r in rs),'|',max(max(a for n,a in r['oldest_age_ms_by_listener'].items() if n!='long') for r in rs),'|',','.join(str(r['aggregate_before_relief']) for r in rs),'|',','.join(str(r['delta']['buf_exhausted']) for r in rs),'|',','.join(str(r['delta']['loop_iterations']) for r in rs),'|',','.join(str(r['backlog'].get('long',[0,0])[1]) for r in rs))
