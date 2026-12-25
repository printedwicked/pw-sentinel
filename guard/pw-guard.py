#!/usr/bin/env python3
"""
PW Guard bridge — makes PW Sentinel work on phones that reach the internet through
the VPN, without an app on the phone (iPhones: iOS allows one VPN at a time, so
the Sentinel app's local DNS VPN can't run next to the VPN).

  phone --(VPN, MagicDNS)--> PW Guard (AdGuard Home on the server, VPN address only)
                                   |  query log, per-client
                                   v
                              pw-guard.py  --report-->  Sentinel hub/device.php  (the same
                                   ^                    endpoint the Android app uses, with
                                   |  rules back        the phone's own pwd_ device key)
                                   +-- writes AdGuard user rules:
                                         ||domain^$client=<phone's 100.64 IP>   (Devices-page rules)
                                         <ip>                                   (signed threat feed:
                                                                                 refuse any answer that
                                                                                 points at a listed address)

The phone shows up on the Sentinel Devices page like an Android phone does: every lookup,
what was refused and why (a = rule | feed | list), rules written there come back here.

Usage (as root on the server):
  pw-guard.py run                     loop forever (the systemd service)
  pw-guard.py once                    one cycle, print what happened
  pw-guard.py status                  enrolled devices, their VPN addresses, last report
  pw-guard.py enrol NODE "Name"       give a VPN node its own Sentinel device key. Reads the
                                      Sentinel dashboard key from STDIN (pipe it in; it is used
                                      once and never written anywhere). The device key it gets
                                      back goes into bridge.json and is never printed.
  pw-guard.py forget NODE             stop reporting for a node (key stays valid on the hub
                                      until revoked on the Devices page)

Once Sentinel runs on the server, phones are linked on the Devices page instead ("VPN node"):
bridge.json "sentinel_local": {"url": "http://127.0.0.1:8080/admin/security/hub/guard.php",
"host": "sentinel.example.com", "token": <guard_token from the hub config>}. Then
no per-phone key is needed and the phone's DNS lands in the same card as its app.

Files: /etc/pw-guard/bridge.json (0600: AdGuard login, device keys)
       /etc/pw-guard/state.json  (query-log cursor, rules per device, last good feed)
"""
import gzip
import hashlib
import zlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import base64
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime

CONF  = os.environ.get('PW_GUARD_CONF',  '/etc/pw-guard/bridge.json')
STATE = os.environ.get('PW_GUARD_STATE', '/etc/pw-guard/state.json')
VERSION = 'pw-guard 1.2'
MAX_EVENTS = 2000
FEED_EVERY = 900

def log(*a):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), *a, flush=True)

def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default

def save(path, data, mode=0o600):
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(tmp, path)

def http(url, data=None, headers=None, auth=None, timeout=20, method=None):
    h = {'User-Agent': VERSION}
    h.update(headers or {})
    if auth:
        h['Authorization'] = 'Basic ' + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(url, data=data, headers=h, method=method)  # noqa: S310  URLs from root-owned guard config
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310  URLs from root-owned guard config
        return r.status, r.read()

# ---------------------------------------------------------------- AdGuard

class Guard:
    def __init__(self, c):
        self.base = c['url'].rstrip('/') + '/control'
        self.auth = c['user'] + ':' + c['pass']
    def get(self, path):
        return json.loads(http(self.base + path, auth=self.auth)[1] or b'null')
    def post(self, path, obj):
        return http(self.base + path, data=json.dumps(obj).encode(), auth=self.auth,
                    headers={'Content-Type': 'application/json'})[0]

def ts(s):
    """AdGuard query-log time (RFC3339, nanoseconds) -> epoch float."""
    s = re.sub(r'(\.\d{6})\d+', r'\1', s)
    return datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()

def querylog_since(g, cursor):
    """Entries newer than cursor (epoch), oldest first."""
    out, older = [], None
    for _ in range(40):                       # at most 40 pages of 500
        q = '/querylog?limit=500' + ('&older_than=' + urllib.parse.quote(older) if older else '')
        page = g.get(q) or {}
        rows = page.get('data') or []
        stop = False
        for r in rows:
            t = ts(r['time'])
            if t <= cursor:
                stop = True
                break
            r['_t'] = t
            out.append(r)
        if stop or not rows or not page.get('oldest'):
            break
        older = page['oldest']
    out.reverse()
    return out

# ---------------------------------------------------------------- the VPN control server

def nodes():
    """VPN nodes -> {ips, online, user, id, given}, keyed by given name (str) and node id (int).
    the VPN control server keeps given names unique; the raw hostname isn't (three phones were "sm-s948u"),
    so a hostname is a key only when one node has it and no given name takes it."""
    try:
        raw = subprocess.run(os.environ.get('VPN_NODES_CMD', 'vpn-control nodes list -o json').split(),  # noqa: S607  fixed docker/tailscale argv on the server
                             capture_output=True, timeout=20, check=True).stdout
        data = json.loads(raw or b'[]') or []
    except Exception as e:
        log('vpn-control nodes list failed:', e)
        return {}
    out, hosts = {}, {}
    for n in data:
        info = {'ips': n.get('ip_addresses') or [], 'online': bool(n.get('online')),
                'user': (n.get('user') or {}).get('name'), 'user_id': (n.get('user') or {}).get('id'), 'id': n.get('id'),
                'given': n.get('given_name') or n.get('name')}
        if info['given']:
            out[info['given']] = info
        if info['id']:
            out[int(info['id'])] = info
        if n.get('name'):
            hosts.setdefault(n['name'], []).append(info)
    for k, same in hosts.items():
        if len(same) == 1:
            out.setdefault(k, same[0])
    return out

def node_of(nmap, node, dev):
    """The VPN node of a device: by the node id Sentinel holds, else by name (first contact, or
    the machine joined again as a new node; the hub then decides whether to re-link it)."""
    return nmap.get(int(dev.get('node_id') or 0)) or nmap.get(node)

# ---------------------------------------------------------------- threat feed

def feed_refresh(conf, state):
    f = conf.get('feed') or {}
    if not f.get('url') or not f.get('pub'):
        return
    if time.time() - state.get('feed_at', 0) < FEED_EVERY:
        return
    try:
        _, body = http(f['url'])
        _, sig = http(f.get('sig') or f['url'].rsplit('.', 1)[0] + '.sig')
        from nacl.signing import VerifyKey
        VerifyKey(bytes.fromhex(f['pub'].strip())).verify(body, bytes.fromhex(sig.decode().strip()))
    except Exception as e:
        log('feed refresh failed (keeping last good copy):', e)
        state['feed_at'] = time.time() - FEED_EVERY + 120     # retry in 2 min
        return
    ips = {}
    for line in body.decode('utf-8', 'replace').splitlines():
        if not line or line.startswith('#'):
            continue
        parts = [p.strip() for p in line.split(';')]
        try:
            ip = str(ipaddress.ip_address(parts[0]))      # single addresses only; AdGuard can't match CIDRs
        except ValueError:
            continue
        ips[ip] = parts[1] if len(parts) > 1 else 'feed'
    state['feed'] = ips
    state['feed_at'] = time.time()
    state['feed_signed'] = 1
    log(f'feed: {len(ips)} addresses, signature ok')

# ---------------------------------------------------------------- rules

def build_rules(conf, state, nmap):
    lines = ['! PW Guard — written by pw-guard.py from the Sentinel Devices page + threat feed.',
             '! Hand edits here are overwritten on the next cycle.']
    for node, dev in sorted((conf.get('devices') or {}).items()):
        info = node_of(nmap, node, dev)
        rules = (state.get('rules') or {}).get(node) or {}
        if not info or not rules.get('domains'):
            continue
        lines.append('! {} ({})'.format(dev.get('name') or node, node))
        for d in rules['domains']:
            d = d.strip().lower().lstrip('.')
            if not re.fullmatch(r'[a-z0-9._\-]{1,253}', d):
                continue
            lines.extend(f"||{d}^$client='{ip}'" for ip in info['ips'])
    feed = state.get('feed') or {}
    if feed:
        lines.append('! Sentinel threat feed: refuse answers pointing at these addresses')
        lines.extend(sorted(feed))
    return lines

# ---------------------------------------------------------------- Sentinel on this box

# X-Forwarded-Proto: without it the site redirects these plain-http calls to https, out through
# Cloudflare, where guard.php answers 404.
def local_map(conf):
    """Phones linked to a VPN node on the Devices page (hub/guard.php). Only when Sentinel
    runs on the server: conf['sentinel_local'] = {url: http://127.0.0.1:8080/admin/security/hub/guard.php,
    host: sentinel.example.com, token}. Returns {node: {id, name, rules_rev, domains}} or {}."""
    s = conf.get('sentinel_local') or {}
    if not s.get('url') or not s.get('token'):
        return {}
    try:
        _, out = http(s['url'] + '?fmt=map', headers={'Host': s.get('host', 'sentinel.example.com'), 'X-Sentinel-Guard': s['token'], 'X-Forwarded-Proto': 'https'}, timeout=15)
        return {d['node']: d for d in (json.loads(out).get('devices') or [])}
    except Exception as e:
        log('Sentinel map unavailable:', e)
        return {}

def local_report(conf, node, body):
    s = conf['sentinel_local']
    _, out = http(s['url'], data=gzip.compress(json.dumps(dict(body, node=node)).encode()),
                  headers={'Host': s.get('host', 'sentinel.example.com'), 'X-Sentinel-Guard': s['token'], 'X-Forwarded-Proto': 'https',
                           'Content-Type': 'application/json', 'Content-Encoding': 'gzip'}, timeout=30)
    return json.loads(out or b'{}')

# ---------------------------------------------------------------- one cycle

def classify(r, feed):
    rules = r.get('rules') or []
    text = rules[0].get('text', '') if rules else ''
    lid = rules[0].get('filter_list_id', 0) if rules else 0
    if lid == 0 and text in feed:
        return 'feed', ('threat feed: ' + feed[text])[:120]
    if lid == 0:
        return 'rule', (re.sub(r"\$client=.*$", '', text) or 'rule')[:120]
    return 'list', LISTS.get(lid, f'list {lid}')

LISTS = {1: 'AdGuard DNS filter', 11: 'URLhaus malicious URLs', 44: 'HaGeZi threat intelligence'}

def events_for(rows, ips, feed):
    agg = {}
    for r in rows:
        if r.get('client') not in ips:
            continue
        q = r.get('question') or {}
        d = (q.get('name') or '').rstrip('.').lower()
        if not d:
            continue
        blocked = str(r.get('reason', '')).startswith('Filtered')
        ans = next((a.get('value') for a in (r.get('answer') or []) if a.get('type') in ('A', 'AAAA')), None)
        if blocked:
            a, w = classify(r, feed)
            k = ('block', d, a, w)
            e = agg.setdefault(k, {'t': round(r['_t'], 3), 'k': 'block', 'd': d, 'a': a, 'w': w, 'n': 0})
        else:
            k = ('dns', d)
            e = agg.setdefault(k, {'t': round(r['_t'], 3), 'k': 'dns', 'd': d, 'n': 0})
            if ans and 'ip' not in e:
                e['ip'] = ans
        e['n'] += 1
    ev = sorted(agg.values(), key=lambda e: e['t'])
    blocks = [e for e in ev if e['k'] == 'block']
    rest = [e for e in ev if e['k'] != 'block']
    return (blocks + rest)[:MAX_EVENTS]                  # never drop a refusal to make room for lookups

def cycle(conf, state, verbose=False):
    g = Guard(conf['adguard'])
    nmap = nodes()
    feed_refresh(conf, state)
    feed = state.get('feed') or {}
    try:
        st = g.get('/status') or {}
        guard_on = bool(st.get('running') and st.get('protection_enabled'))
    except Exception as e:
        log('AdGuard unreachable:', e)
        return
    devices = dict(conf.get('devices') or {})
    linked = local_map(conf)
    for node, d in linked.items():                   # Devices-page link wins over a pwd_ key
        devices[node] = {'local': True, 'id': d['id'], 'name': d['name'], 'node_id': d.get('node_id')}
        state.setdefault('rules', {})[node] = {'rev': d.get('rules_rev'), 'domains': d.get('domains') or []}
    state.setdefault('rules', {})
    state.setdefault('last', {})
    state.setdefault('cursors', {})
    # One cursor per phone: a newly enrolled phone starts with whatever the guard's log
    # still holds (24 h), so lookups made before enrolment aren't lost.
    for node in devices:
        state['cursors'].setdefault(node, time.time() - 86400)
    floor = min(state['cursors'].values()) if state['cursors'] else time.time()
    rows = querylog_since(g, floor)
    for node, dev in devices.items():
        info = node_of(nmap, node, dev)
        if not info:
            if verbose:
                log(node, ': not on the VPN (no such node)')
            continue
        since = state['cursors'][node]
        mine_rows = [r for r in rows if r['_t'] > since]
        ev = events_for(mine_rows, set(info['ips']), feed)
        if not ev and not info['online']:               # nothing to say and the phone is away
            if rows:
                state['cursors'][node] = max(since, rows[-1]['_t'])
            continue
        mine = (state['rules'].get(node) or {})
        # user_id: the hub re-links a card to a re-joined node only for the card's own the VPN control server user
        body = {'v': 1, 'app_ver': VERSION, 'node_id': info['id'], 'user_id': info.get('user_id'),
                'device': {'model': dev.get('model') or 'iPhone'},
                'net': {'type': 'vpn', 'vpn': 1, 'via': 'VPN', 'ip': (info['ips'] or [None])[0], 'online': info['online']},
                'guard': {'on': int(guard_on), 'via': 'vpn', 'host': 'sentinel-gw', 'feed_count': len(feed),
                          'feed_at': int(state.get('feed_at') or 0), 'feed_signed': int(bool(state.get('feed_signed'))),
                          'lists': [LISTS[k] for k in (11, 44)]},
                'events': ev}
        if mine.get('rev'):
            body['rules_rev'] = mine['rev']
        try:
            if dev.get('local'):
                res = local_report(conf, node, body)
            else:
                _code, out = http(conf['hub'], data=gzip.compress(json.dumps(body).encode()),
                                  headers={'Content-Type': 'application/json', 'Content-Encoding': 'gzip',
                                           'X-Sentinel-Device': dev['key']}, timeout=30)
                res = json.loads(out or b'{}')
        except urllib.error.HTTPError as e:
            log(node, f': hub refused the report ({e.code}) — key revoked or paused?')
            continue
        except Exception as e:
            log(node, ': report failed:', e)
            continue
        if res.get('rules'):
            state['rules'][node] = {'rev': res['rules'].get('rev'), 'domains': res['rules'].get('domains') or []}
        if rows:
            state['cursors'][node] = max(since, rows[-1]['_t'])
        state['last'][node] = {'at': int(time.time()), 'sent': len(ev), 'accepted': res.get('accepted')}
        if verbose or ev:
            log('{}: {} events sent, {} accepted, {} rules'.format(node, len(ev), res.get('accepted'),
                len((state['rules'].get(node) or {}).get('domains') or [])))
    lines = build_rules(dict(conf, devices=devices), state, nmap)
    h = hashlib.sha256('\n'.join(lines).encode()).hexdigest()
    if h != state.get('rules_hash'):
        try:
            g.post('/filtering/set_rules', {'rules': lines})
            state['rules_hash'] = h
            log(f'AdGuard rules updated: {len(lines)} lines')
        except Exception as e:
            log('AdGuard set_rules failed:', e)
    save(STATE, state)

# ---------------------------------------------------------------- commands

def cmd_enrol(conf, node, name):
    token = sys.stdin.readline().strip()
    if not token:
        sys.exit('no dashboard key on stdin')
    nm = nodes()
    if node not in nm:
        sys.exit(f'no VPN node named {node!r} (pw-guard.py status lists them)')
    url = conf['hub'] + '?fmt=enrol&key=' + urllib.parse.quote(token)
    body = {'name': name, 'model': 'iPhone', 'app_ver': VERSION}
    try:
        _, out = http(url, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
        res = json.loads(out)
    except Exception as e:
        sys.exit(f'enrol failed: {e}')
    if not res.get('ok') or not res.get('key'):
        sys.exit('enrol refused')
    conf.setdefault('devices', {})[node] = {'key': res['key'], 'name': name, 'id': res.get('id')}
    save(CONF, conf)
    print('enrolled {} as Sentinel device #{} ({}); key stored in {}'.format(node, res.get('id'), name, CONF))

def cmd_status(conf, state):
    nm = nodes()
    print('VPN nodes:')
    seen = set()
    for _k, n in sorted(nm.items(), key=lambda kv: str(kv[0])):
        if n['id'] in seen:
            continue
        seen.add(n['id'])
        print('  {!s:<22} {!s:<8} {!s:<16} {}'.format(n['given'], n['user'] or '', ', '.join(n['ips'][:1]), 'online' if n['online'] else 'offline'))
    print('Reporting to Sentinel:')
    for node, dev in (conf.get('devices') or {}).items():
        last = (state.get('last') or {}).get(node) or {}
        print('  {!s:<22} device #{} {!s:<20} last report {}'.format(node, dev.get('id'), dev.get('name'),
              time.strftime('%H:%M:%S', time.localtime(last['at'])) if last else 'never'))
    print('Threat feed: {} addresses, {}'.format(len(state.get('feed') or {}),
          'fetched ' + time.strftime('%H:%M', time.localtime(state['feed_at'])) if state.get('feed_at') else 'not fetched yet'))

def main():
    conf = load(CONF, None)
    if conf is None:
        sys.exit('missing ' + CONF + ' (see guard/README.md)')
    state = load(STATE, {})
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'once'
    if cmd == 'run':
        every = max(30, int(conf.get('upload_s', 60)))
        log(VERSION, f'running, every {every}s')
        while True:
            try:
                cycle(conf, state)
            except Exception as e:
                log('cycle error:', repr(e))
            time.sleep(every)
            conf = load(CONF, conf)                      # pick up new enrolments without a restart
    elif cmd == 'once':
        cycle(conf, state, verbose=True)
    elif cmd == 'status':
        cmd_status(conf, state)
    elif cmd == 'enrol' and len(sys.argv) >= 4:
        cmd_enrol(conf, sys.argv[2], sys.argv[3])
    elif cmd == 'forget' and len(sys.argv) >= 3:
        (conf.get('devices') or {}).pop(sys.argv[2], None)
        save(CONF, conf)
        (state.get('cursors') or {}).pop(sys.argv[2], None)
        save(STATE, state)
        print('forgot', sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)

if __name__ == '__main__':
    main()
