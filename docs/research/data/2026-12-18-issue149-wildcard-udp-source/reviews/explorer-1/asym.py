import os, socket, subprocess, sys, time
import matrix

def drive(versions):
    print('kernel',os.uname().release); matrix.setup()
    matrix.h('link','add','hp2','type','veth','peer','name','cp2'); matrix.h('link','set','cp2','netns','client');
    for n,d in [('host','hp2'),('client','cp2')]:
        matrix.ip('-n',n,'link','set',d,'up'); matrix.run('ip','netns','exec',n,'sysctl','-qw',f'net.ipv4.conf.{d}.rp_filter=0','net.ipv4.conf.all.rp_filter=0')
    matrix.h('addr','add','192.0.3.1/24','dev','hp2'); matrix.h('-6','addr','add','fd9f:3::1/64','dev','hp2','nodad')
    matrix.ip('-n','client','addr','add','192.0.3.99/24','dev','cp2'); matrix.ip('-n','client','-6','addr','add','fd9f:3::99/64','dev','cp2','nodad')
    matrix.ip('-n','client','route','replace','192.0.2.1/32','via','192.0.3.1','dev','cp2')
    matrix.ip('-n','client','-6','route','replace','fd9f:2::1/128','via','fd9f:3::1','dev','cp2')
    for n,d,a,peer,peerdev in [('host','hp2','fd9f:3::99','client','cp2'),('client','cp2','fd9f:3::1','host','hp2'),('host','hp','fd9f:1::99','client','cp'),('client','cp','fd9f:1::1','host','hp')]:
        matrix.ip('-n',n,'-6','neigh','replace',a,'lladdr',matrix.mac(peer,peerdev),'nud','permanent','dev',d)
    print(matrix.ip('-n','client','route','get','192.0.2.1','from','192.0.1.99'))
    print(matrix.h('route','get','192.0.1.99','from','192.0.2.1'))
    print(matrix.ip('-n','client','-6','route','get','fd9f:2::1','from','fd9f:1::99'))
    print(matrix.h('-6','route','get','fd9f:1::99','from','fd9f:2::1'))
    blog=open('/work/asym.up.log','w'); b=subprocess.Popen(['ip','netns','exec','host','python3','-u','/work/matrix.py','backend'],stdout=blog,stderr=blog)
    try:
        for version in versions.split(','):
            p=matrix.start(version,2)
            try:
                for i in range(2): print(version, i, matrix.run('ip','netns','exec','client','python3','-u',__file__,'client'),end='')
                if version == 'mutant': print(version, matrix.cli_cmd('client','scopes','cp'),end='')
            finally:
                p.terminate(); p.wait(timeout=5)
                lines=open(f'/work/{version}.log').read().splitlines()
                for ln in lines:
                    if ln.startswith('[info ] zl4_') and 'io_errors' in ln or ln.startswith('[info ] zl4_udp'): print(ln)
    finally:
        b.terminate(); b.wait(timeout=5); print(open(blog.name).read(),end='')

def client():
    for l,dst,src in [('v4','192.0.2.1','192.0.1.99'),('v6','192.0.2.1','192.0.1.99'),('v6','fd9f:2::1','fd9f:1::99')]:
        s=matrix.sock(dst,src); s.connect((dst,matrix.PORTS[l])); d=f'asym-{l}-{dst}'.encode(); s.send(d)
        try:
            reply, peer=s.recvfrom(2048); print(l,dst,reply==d,peer)
        except OSError as e: print(l,dst,type(e).__name__)
        s.close()

if __name__=='__main__': globals()[sys.argv[1]](*sys.argv[2:])
