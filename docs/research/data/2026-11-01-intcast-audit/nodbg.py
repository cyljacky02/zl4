import json, glob, os
tot_pre = nodbg_pre = tot_post = nodbg_post = 0
arts = set()
for f in glob.glob('ir/*.pre.json'):
    if 'compiler_rt' in f:
        continue
    for t in json.load(open(f))['truncs']:
        tot_pre += 1
        nodbg_pre += 0 if t['chain'] else 1
for f in glob.glob('ir/*.post.json'):
    if 'compiler_rt' in f:
        continue
    for t in json.load(open(f))['truncs']:
        tot_post += 1
        if not t['chain']:
            nodbg_post += 1
            arts.add(os.path.basename(f))
print('pre nsw truncs', tot_pre, 'without dbg', nodbg_pre)
print('post nsw truncs', tot_post, 'without dbg', nodbg_post, sorted(arts))
