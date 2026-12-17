import sys, html, re
s = open(sys.argv[1], encoding='utf-8', errors='replace').read()
def grab(pat):
    m = re.search(pat, s, re.S)
    return m.group(1) if m else ''
def text(h):
    h = re.sub(r'<br\s*/?>', '\n', h); h = re.sub(r'</(div|tr)>', '\n', h); h = re.sub(r'<[^>]+>', '', h)
    return html.unescape(h)
subj = text(grab(r"<div class='commit-subject'>(.*?)</div>"))
msg = text(grab(r"<div class='commit-msg'>(.*?)</div>"))
info = text(grab(r"<table summary='commit info' class='commit-info'>(.*?)</table>"))
diff = text(grab(r"<table summary='diff' class='diff'>(.*?)</table>"))
print('COMMIT INFO\n' + info.strip()[:600]); print('\nSUBJECT: ' + subj.strip()); print('\n' + msg.strip()[:2500])
print('\n--- diff (capped)\n' + '\n'.join(diff.splitlines()[:180]))
