#!/usr/bin/env python3
"""
PW Sentinel agent gateway — where PCs, laptops and tablets on the VPN report.

  PC (PW Sentinel agent, SYSTEM task) --HTTP over the VPN (WireGuard)--> this gateway
      listening on the server's VPN address only (sentinel-gw:8787)
          |  who is talking = the WireGuard source address -> the VPN control server node name.
          |  The VPN authenticated that address with the node's key, so the machine
          |  needs no Sentinel key of its own and can't claim to be another node.
          v
      Sentinel hub/endpoint.php on 127.0.0.1:8080 (guard token, like pw-guard.py)

  GET  /agent/version?os=windows&arch=amd64|arm64
                                   the Windows agent exe: {"kind":"exe","ver","sha256","tray_sha256"}
  GET  /agent/win/<arch>/pwsentinel.exe       the Windows agent (service + CLI)
  GET  /agent/win/<arch>/pwsentinel-tray.exe  its notification-area icon
  GET  /agent/install.ps1          the installer (iwr ... | iex from an elevated prompt on the VPN):
                                   downloads the exe for the machine's arch and runs "pwsentinel install"
  GET  /agent/version              the 1.x PowerShell agent's {ver, sha256} (legacy; 1.1.0 is the
  GET  /agent/PWSentinelAgent.ps1  one that migrates a machine to the exe)
  GET  /agent/version?os=linux     the Linux agent's {ver, sha256}
  GET  /agent/pw-sentinel-agent.sh the Linux agent (servers, OpenWrt routers)
  GET  /agent/<installer>         the Linux agent's installer, install-linux.sh (exact route in AGENT_FILES;
                                   fetch it with curl or wget and pipe it to sh, as root)
  GET  <any file above>.sig        its detached Ed25519 signature (base64, one line), 404 when the
                                   build is unsigned. Made by go/cmd/pw-sign on the build machine;
                                   agents check it before they swap.
  GET  extra routes                optional, config-driven (PW_AGENT_EXTRA_ROUTES, see below)
  POST /report                     agent report (JSON, gzip allowed) -> hub/endpoint.php;
                                   the reply gains "agent": the build for the report's platform
                                   (+ arch and kind for the exe), so each agent only updates from
                                   its own file

Nothing here is reachable from the internet: the socket is bound to the VPN address, ufw
allows 8787 only on tailscale0, and the VPN control server policy lets VPN users reach it.

Usage (root, systemd unit sentinel-agent-gw.service, see guard/README.md):
  sentinel-agent-gw.py run          serve
  sentinel-agent-gw.py whois IP     which node a VPN address belongs to (debug)

Files: /etc/pw-guard/bridge.json   sentinel_local {url, host, token} (shared with pw-guard.py)
       /etc/pw-guard/agent/        PWSentinelAgent.ps1, Install-PWSentinelAgent.ps1,
                                   pw-sentinel-agent.sh, install-linux.sh,
                                   win/<arch>/pwsentinel.exe, pwsentinel-tray.exe, version.json,
                                   and a <file>.sig beside any of them once builds are signed

Extra routes: scripts beyond the agent's own. PW_AGENT_EXTRA_ROUTES names a JSON file
{"/agent/<name>": "<file in the agent dir>", ...}; unset, "none" or "" = no extra routes. A route
whose file is not in the agent dir answers 404 like any other unknown path.
"""
import gzip
import hashlib
import zlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pathlib
import zlib

CONF = os.environ.get('PW_GUARD_CONF', '/etc/pw-guard/bridge.json')
AGENT_DIR = os.environ.get('PW_AGENT_DIR', '/etc/pw-guard/agent')
PORT = int(os.environ.get('PW_AGENT_PORT', '8787'))
VERSION = 'sentinel-agent-gw 1.5'
MAX_BODY = 2 * 1024 * 1024          # the report, both as sent and once unpacked
MIN_GAP = 20                      # seconds between reports from one address

def log(*a):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), *a, flush=True)

def gunzip(raw, limit=MAX_BODY):
    """Unpack one gzip body, stopping at limit: a few KB can otherwise unpack to gigabytes."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(raw, limit + 1)
    if len(out) > limit:
        raise ValueError('size')
    if not d.eof:
        raise ValueError('truncated gzip')
    return out

# ---------------------------------------------------------------- who is talking

class Nodes:
    """VPN address -> {node, user}. Refreshed from the VPN control server every 60 s, or on a miss (at most every 10 s)."""
    def __init__(self):
        self.by_ip, self.at, self.lock = {}, 0.0, threading.Lock()
    def _load(self):
        raw = subprocess.run(os.environ.get('VPN_NODES_CMD', 'vpn-control nodes list -o json').split(),  # noqa: S607  fixed docker/tailscale argv on the server
                             capture_output=True, timeout=20, check=True).stdout
        m = {}
        for n in json.loads(raw or b'[]') or []:
            name = n.get('given_name') or n.get('name')
            for ip in n.get('ip_addresses') or []:
                u = n.get('user') or {}
                # user_id: Sentinel stamps the device with its VPN control server user (crew keys, 065)
                m[ip] = {'node': name, 'user': u.get('name'), 'user_id': u.get('id'), 'node_id': n.get('id'), 'online': bool(n.get('online'))}
        self.by_ip, self.at = m, time.time()
    def who(self, ip):
        with self.lock:
            age = time.time() - self.at
            if age > 60 or (ip not in self.by_ip and age > 10):
                try:
                    self._load()
                except Exception as e:
                    log('vpn-control nodes list failed:', e)
            return self.by_ip.get(ip)

NODES = Nodes()

AGENTS = {   # platform -> (agent file, version pattern); each agent self-updates only from its own
    'windows': ('PWSentinelAgent.ps1', rb"\$AgentVersion\s*=\s*'([0-9.]+)'"),
    'linux':   ('pw-sentinel-agent.sh', rb"(?m)^AGENT_VERSION='([0-9.]+)'"),
}

def agent_dir(node):
    """Where a node's builds come from: agent/canary/ (a full copy of agent/ holding the next build)
    for the node names in canary/nodes.json, so one machine takes a build first; else agent/."""
    d = os.path.join(AGENT_DIR, 'canary')
    try:
        names = json.loads(pathlib.Path(os.path.join(d, 'nodes.json')).read_text())
        # a list only: a bare string would match by substring ("pc" in "office-pc") and send the canary build out
        return d if isinstance(names, list) and node in names else AGENT_DIR
    except (OSError, ValueError, TypeError):
        return AGENT_DIR

def agent_info(platform='windows', base=AGENT_DIR):
    name, pat = AGENTS.get(platform) or AGENTS['windows']
    try:
        b = pathlib.Path(os.path.join(base, name)).read_bytes()
    except OSError:
        return None
    m = re.search(pat, b)
    return {'ver': m.group(1).decode() if m else '0', 'sha256': hashlib.sha256(b).hexdigest()}

WIN_ARCHES = ('amd64', 'arm64')
WIN_FILES = ('pwsentinel.exe', 'pwsentinel-tray.exe')
_EXE_CACHE = {}

def exe_info(arch, base=AGENT_DIR):
    """The Windows exe build for one arch: {kind, ver, sha256, tray_sha256}, or None when not deployed.
    win/<arch>/version.json (written by build.sh) carries the version; hashes are of the files themselves."""
    if arch not in WIN_ARCHES:
        return None
    d = os.path.join(base, 'win', arch)
    try:
        st = tuple(os.stat(os.path.join(d, f)).st_mtime_ns for f in WIN_FILES)
    except OSError:
        return None
    hit = _EXE_CACHE.get(d)
    if hit and hit[0] == st:
        return hit[1]
    try:
        ver = json.loads(pathlib.Path(os.path.join(d, 'version.json')).read_text()).get('ver') or '0'
    except Exception:
        ver = '0'
    info = {'kind': 'exe', 'ver': ver,
            'sha256': hashlib.sha256(pathlib.Path(os.path.join(d, WIN_FILES[0])).read_bytes()).hexdigest(),
            'tray_sha256': hashlib.sha256(pathlib.Path(os.path.join(d, WIN_FILES[1])).read_bytes()).hexdigest()}
    _EXE_CACHE[d] = (st, info)
    return info

def norm_arch(a):
    a = (a or '').lower()
    if a in ('amd64', 'x64', 'x86_64'):
        return 'amd64'
    if a in ('arm64', 'aarch64'):
        return 'arm64'
    return None

# ---------------------------------------------------------------- the scripts we serve

# The agent's own files are fixed here; any other script is an extra route from config (module docstring).
AGENT_FILES = {'/agent/PWSentinelAgent.ps1': 'PWSentinelAgent.ps1', '/agent/install.ps1': 'Install-PWSentinelAgent.ps1',
               '/agent/pw-sentinel-agent.sh': 'pw-sentinel-agent.sh', '/agent/install.sh': 'install-linux.sh'}
EXTRA_ROUTES_DEFAULT = {}

def extra_routes():
    """{route: file} from PW_AGENT_EXTRA_ROUTES (a JSON file); 'none' or '' = none; unset = the default.
    Only /agent/<name> routes that don't shadow an agent route, only plain file names in the agent dir."""
    src = os.environ.get('PW_AGENT_EXTRA_ROUTES')
    if src is None:
        routes = dict(EXTRA_ROUTES_DEFAULT)
    elif src.strip().lower() in ('', 'none'):
        return {}
    else:
        try:
            routes = json.loads(pathlib.Path(src).read_text())
            if not isinstance(routes, dict):
                raise ValueError('not a JSON object')
        except Exception as e:
            log(f'extra routes: cannot read {src} ({e}); serving none')
            return {}
    ok = {}
    for route, name in routes.items():
        if (isinstance(route, str) and isinstance(name, str)
                and re.fullmatch(r'/agent/[A-Za-z0-9._-]+', route) and not route.endswith('.sig')
                and route not in AGENT_FILES and route != '/agent/version'
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', name)):
            ok[route] = name
        else:
            log(f'extra routes: skipped {route!r} -> {name!r}')
    return ok

EXTRA_ROUTES = extra_routes()

def sentinel():
    s = json.loads(pathlib.Path(CONF).read_text()).get('sentinel_local') or {}
    if not s.get('url') or not s.get('token'):
        raise RuntimeError('bridge.json has no sentinel_local')
    return re.sub(r'guard\.php$', 'endpoint.php', s['url']), s.get('host', 'sentinel.example.com'), s['token']

# ---------------------------------------------------------------- HTTP

LAST = {}

class H(BaseHTTPRequestHandler):
    server_version = VERSION
    sys_version = ''
    timeout = 20

    def log_message(self, fmt, *a): pass            # one line per report below instead

    def send(self, code, body, ctype='application/json', extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if len(body) > 1 << 20:                 # an exe over a relayed VPN path can take minutes: no 20 s cut-off
            self.connection.settimeout(600)
            for i in range(0, len(body), 256 << 10):
                self.wfile.write(body[i:i + (256 << 10)])
            self.wfile.flush()
        else:
            self.wfile.write(body)

    def peer(self):
        ip = self.client_address[0]
        who = NODES.who(ip)
        if not who:
            log(ip, 'not a VPN node — refused')
            self.send(404, b'not found\n', 'text/plain')
        return ip, who

    def do_GET(self):
        ip, who = self.peer()
        if not who:
            return
        base = agent_dir(who['node'])
        path, _, qs = self.path.partition('?')
        q = dict(kv.split('=', 1) for kv in qs.split('&') if '=' in kv) if qs else {}
        files = dict(AGENT_FILES, **EXTRA_ROUTES)
        if path == '/agent/version':
            plat = q.get('os', 'windows')
            arch = norm_arch(q.get('arch'))
            if plat == 'windows' and arch:                       # the exe for this arch
                return self.send(200, exe_info(arch, base) or {'kind': 'exe', 'ver': '0', 'sha256': '', 'tray_sha256': ''})
            return self.send(200, agent_info(plat, base) or {'ver': '0', 'sha256': ''})
        # "<build>.sig" beside each build, matched by
        # the same fixed patterns / route table as the build itself (no path from the request reaches
        # the disk). X-Agent-Sha256 stays on the builds for agents up to 2.2.4 / 1.1.0; newer ones
        # ignore it (a hash in the same response proves nothing).
        m = re.match(r'^/agent/win/(amd64|arm64)/(pwsentinel(?:-tray)?\.exe)(\.sig)?$', path)
        if m:
            name = m.group(2) + (m.group(3) or '')
            try:
                b = pathlib.Path(os.path.join(base, 'win', m.group(1), name)).read_bytes()
            except OSError:
                return self.send(404, b'not found\n', 'text/plain')
            log('{} ({}) fetched win/{}/{}'.format(who['node'], ip, m.group(1), name))
            if m.group(3):
                return self.send(200, b, 'text/plain; charset=utf-8')
            return self.send(200, b, 'application/octet-stream', {'X-Agent-Sha256': hashlib.sha256(b).hexdigest()})
        is_sig = path.endswith('.sig') and path[:-4] in files
        if path in files or is_sig:
            name = files[path[:-4]] + '.sig' if is_sig else files[path]
            try:
                b = pathlib.Path(os.path.join(base, name)).read_bytes()
            except OSError:
                return self.send(404, b'not found\n', 'text/plain')
            log('{} ({}) fetched {}'.format(who['node'], ip, name))
            if is_sig:
                return self.send(200, b, 'text/plain; charset=utf-8')
            return self.send(200, b, 'text/plain; charset=utf-8', {'X-Agent-Sha256': hashlib.sha256(b).hexdigest()})
        self.send(404, b'not found\n', 'text/plain')

    def do_POST(self):
        ip, who = self.peer()
        if not who:
            return
        if self.path != '/report':
            return self.send(404, b'not found\n', 'text/plain')
        now = time.time()
        if now - LAST.get(ip, 0) < MIN_GAP:
            return self.send(429, {'ok': 0, 'err': 'too soon'})
        LAST[ip] = now
        n = int(self.headers.get('Content-Length') or 0)
        if n <= 0 or n > MAX_BODY:
            return self.send(413, {'ok': 0, 'err': 'size'})
        raw = self.rfile.read(n)
        try:
            if (self.headers.get('Content-Encoding') or '') == 'gzip':
                raw = gunzip(raw)
            if len(raw) > MAX_BODY:
                raise ValueError('size')
            report = json.loads(raw)
            if not isinstance(report, dict):
                raise ValueError('shape')
        except Exception:
            return self.send(400, {'ok': 0, 'err': 'bad report'})
        body = json.dumps({'node': who['node'], 'node_id': who.get('node_id'), 'user': who['user'], 'user_id': who.get('user_id'), 'ip': ip, 'report': report}).encode()
        try:
            url, host, token = sentinel()
            req = urllib.request.Request(url, data=gzip.compress(body), method='POST', headers={  # noqa: S310  sentinel URL from root-owned bridge.json
                'Host': host, 'X-Sentinel-Guard': token, 'X-Forwarded-Proto': 'https', 'User-Agent': VERSION,
                'Content-Type': 'application/json', 'Content-Encoding': 'gzip'})
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  sentinel URL from root-owned bridge.json
                res = json.loads(r.read() or b'{}')
        except urllib.error.HTTPError as e:
            log('{} ({}): Sentinel refused ({}) — device paused/revoked, or auto-enrol off'.format(who['node'], ip, e.code))
            return self.send(403, {'ok': 0, 'err': 'refused by Sentinel'})
        except Exception as e:
            log('{} ({}): Sentinel unreachable: {}'.format(who['node'], ip, e))
            return self.send(502, {'ok': 0, 'err': 'Sentinel unreachable'})
        dev = report.get('device') if isinstance(report.get('device'), dict) else {}
        plat = str(dev.get('platform') or 'windows').lower()
        ag = report.get('agent') if isinstance(report.get('agent'), dict) else {}
        if plat == 'windows' and ag.get('kind') == 'exe':      # the exe agent: its own arch's build
            res['agent'] = exe_info(norm_arch(ag.get('arch')) or norm_arch(dev.get('arch')), agent_dir(who['node']))
        else:
            res['agent'] = agent_info(plat, agent_dir(who['node']))
        log('{} ({}, {}): report {} bytes -> device #{}{}, {} events'.format(who['node'], ip, who['user'], len(raw),
            res.get('id'), ' (new)' if res.get('created') else '', res.get('accepted')))
        self.send(200, res)

def vpn_ip():
    out = subprocess.run(['tailscale', 'ip', '-4'], capture_output=True, text=True, timeout=10).stdout.split()  # noqa: S607  fixed docker/tailscale argv on the server
    return out[0] if out else None

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'run':
        ip = os.environ.get('PW_AGENT_BIND') or vpn_ip()
        if not ip:
            sys.exit('the server is not on the VPN yet (tailscale ip -4 is empty)')
        srv = ThreadingHTTPServer((ip, PORT), H)
        srv.daemon_threads = True
        exes = ', '.join('{} {}'.format(a, (exe_info(a) or {}).get('ver', 'missing')) for a in WIN_ARCHES)
        log(VERSION, 'listening on {}:{} (VPN only); ps1 agent {}; exe {}'.format(ip, PORT, (agent_info() or {}).get('ver', 'missing'), exes))
        srv.serve_forever()
    elif cmd == 'whois' and len(sys.argv) > 2:
        print(NODES.who(sys.argv[2]))
    else:
        print(__doc__)
        sys.exit(2)

if __name__ == '__main__':
    main()
