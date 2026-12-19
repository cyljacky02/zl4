"""Controlled burst; proxy buffer geometry, SQ depth and socket buffers all default. Local veth namespaces only."""
import sys, pathlib as P
sys.argv.insert(1,'burst')
exec(compile(P.Path('lab.py').read_text().split("if sys.argv[1]=='policy':policy()")[0],'lab.py','exec'))
flows,num,size,rate=map(int,sys.argv[3:7]);total=flows*num
assert 1<=flows<=128 and 1<=num<=60 and 64<=size<=32000 and 1<=rate<=160
link(C,'s','10.60.0.1/24','10.60.0.2/24')
os.setns(C);clients=[udp() for _ in range(flows)]
for c in clients:c.connect(('10.60.0.1',27901))
os.setns(H);b=backend()
conf=f'workers 1\naffinity off\nstats 127.0.0.1:28727\nlisten udp 0.0.0.0:27901 {{\n server 127.0.0.1:{b.getsockname()[1]}\n}}\n'
P.Path('default.conf').write_text(conf)
print('geometry default','flows',flows,'num',num,'payload',size,'rate-Mbit',rate,'egress-MTU',ip('-o link show dev s').split('mtu ')[1].split()[0])
with open('default.log','w') as out:p=sp.Popen([sys.argv[2],'-c','default.conf'],stdout=out,stderr=sp.STDOUT)
try:
    until=time.monotonic()+4
    while time.monotonic()<until and p.poll() is None:
        try: get_metrics();break
        except ConnectionRefusedError: time.sleep(.01)
    else:raise RuntimeError(P.Path('default.log').read_text()[:1400])
    print('listener',cmd('ss','-lunm','sport','=','27901'))
    peers=[];expected={}
    for i,c in enumerate(clients):
        q=struct.pack('!I',i);c.send(q);r,peer=b.recvfrom(2048);assert q==r;peers.append(peer)
        for seq in range(num):
            frame=hashlib.shake_256(struct.pack('!II',i,seq)).digest(size)
            expected[frame]=(i,seq)
    assert len(set(peers))==len(clients) and len(expected)==total
    before=get_metrics();assert before['udp_sessions_active']==flows
    ring=next(f for f in P.Path(f'/proc/{p.pid}/fd').iterdir() if os.readlink(f)=='anon_inode:[io_uring]')
    fdinfo=P.Path(f'/proc/{p.pid}/fdinfo/{ring.name}')
    cmd('tc','qdisc','add','dev','s','root','tbf','rate',f'{rate}mbit','burst','1600','latency','45s')
    t0=time.monotonic()
    for frame,(i,j) in sorted(expected.items(),key=lambda kv:kv[1][1]):
        b.sendto(frame,peers[i])
        if i==len(peers)-1:time.sleep(.0004)
    print('burst injected in s',round(time.monotonic()-t0,4))
    last=time.monotonic();seen=set();bad=collections.Counter();peak=-1;attempts=0;missing_samples=0
    while time.monotonic()-t0<17 and time.monotonic()-last<1:
        if attempts<30:
            info=fdinfo.read_text();attempts+=1
            if 'PollList:' in info: peak=max(peak,len(re.findall(r'^\s*op=(?:9|26),',info,re.M)))
            else: missing_samples+=1
        ready=select.select(clients,[],[],.1)[0]
        if not ready and len(seen)==total:break
        for c in ready:
            pkt,src=c.recvfrom(65535);last=time.monotonic()
            if pkt not in expected:bad['foreign_or_corrupt']+=1;continue
            i,j=expected[pkt]
            if c!=clients[i] or src!=('10.60.0.1',27901):bad['wrong_peer']+=1;continue
            if pkt in seen:bad['duplicate']+=1
            seen.add(pkt)
    delta={k:v-before[k] for k,v in get_metrics().items()}
    print('expected',total,'exact',len(seen),'missing',total-len(seen),'bad',dict(bad),'elapsed_s',round(time.monotonic()-t0,3),'peak observed polled sends',peak,'unavailable samples',missing_samples)
    print('metrics delta',delta)
    print('egress',cmd('tc','-s','qd','show','dev','s').splitlines()[:3])
    print('udp kernel',cmd('nstat','-asz','UdpInErrors','UdpRcvbufErrors','UdpSndbufErrors'))
    assert delta['udp_packets_down']==total and not bad and delta['io_errors']==total-len(seen)
finally:end(p)
