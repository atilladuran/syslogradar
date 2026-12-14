#!/usr/bin/env python3
"""Live syslog packet metadata monitoring for authorized Linux interfaces."""
import argparse
import math
import fcntl
import stat
import resource
import csv
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time

VERSION = '1.1.0'
LINE = re.compile(r'\b(IP6|IP)\s+(\S+)\s+>\s+(\S+):\s+(.*)')
def parse(line, port):
    m = LINE.search(line)
    if not m:
        return None
    family, source, dest, detail = m.groups()
    try:
        address, sport = source.rsplit('.', 1)
        _, dport = dest.rsplit('.', 1)
        if int(dport) != port:
            return None
        ip = str(ipaddress.ip_address(address))
        int(sport)
    except ValueError:
        return None
    if detail.startswith('UDP'):
        proto = 'UDP'
    elif detail.startswith('Flags ['):
        proto = 'TCP'
    else:
        return None
    return ip, proto

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--interface', default='any')
    p.add_argument('--port', type=int, default=514)
    p.add_argument('--duration', type=float, default=60)
    p.add_argument('--refresh', type=float, default=10)
    p.add_argument('--idle', type=float, default=60)
    p.add_argument('--max-sources', type=int, default=2000)
    p.add_argument('--output-dir', type=Path)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('--max-packets', type=int, default=50000)
    a = p.parse_args()
    if not all(math.isfinite(v) for v in (a.duration,a.refresh,a.idle)) or not 1<=a.duration<=600 or not 5<=a.refresh<=60 or not 1<=a.max_packets<=1000000 or not 1<=a.max_sources<=10000:
        p.error('Invalid capture budget')
    if not 1<=a.port<=65535 or a.duration<0 or min(a.refresh,a.idle)<=0 or a.max_sources<1:
        p.error('Invalid port, duration, interval or source limit')
    if not shutil.which('tcpdump'):
        p.error('tcpdump is required')
    if a.output_dir and not a.output_dir.is_dir():
        p.error('Output directory must exist')
    os.umask(0o077)
    os.nice(19)
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS,(min(x for x in (soft,hard,256*1024*1024) if x != resource.RLIM_INFINITY),hard))
    lockdir = Path('/tmp') / f'syslogradar-lock-{os.getuid()}'
    lockdir.mkdir(mode=0o700,exist_ok=True)
    info = lockdir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise OSError('Unsafe lock directory')
    lockfile = os.fdopen(os.open(lockdir/'capture.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+')
    fcntl.flock(lockfile,fcntl.LOCK_EX|fcntl.LOCK_NB)
    out = None
    if a.output_dir:
        parent = a.output_dir / f'syslogradar-reports-{os.getuid()}'
        parent.mkdir(mode=0o700,exist_ok=True)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise OSError('Unsafe report directory')
        if sum(1 for _ in parent.iterdir()) >= 10:
            raise OSError('Report limit reached; move old reports manually')
    env = dict(os.environ, LC_ALL='C')
    args = ['tcpdump','-i',a.interface,'-nn','-Q','in','-l','-q','-s','128','-c',str(a.max_packets),'-B','1024','dst port '+str(a.port)+' and (udp or tcp)']
    # Non-quiet summaries expose TCP Flags needed for protocol classification.
    args.remove('-q')
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors='replace', env=env, start_new_session=True)
    rows = {}
    lock = threading.Lock()
    done = threading.Event()
    errors = queue.Queue(maxsize=32)
    counters = dict(unparsed=0, overflow=0, summaries=0)
    start = time.monotonic()
    def capture():
        try:
            for line in proc.stdout:
                parsed = parse(line,a.port)
                with lock:
                    counters['summaries'] += 1
                    if not parsed:
                        counters['unparsed'] += 1
                        continue
                    ip, proto = parsed
                    now = time.time()
                    if ip not in rows:
                        if len(rows)>=a.max_sources:
                            counters['overflow'] += 1
                            continue
                        rows[ip] = dict(source=ip,UDP=0,TCP=0,first=now,last=now)
                    rows[ip][proto]+=1
                    rows[ip]['last']=now
        finally:
            done.set()
    def stderr():
        for line in proc.stderr:
            try:
                errors.put_nowait(line.strip())
            except queue.Full:
                try:
                    errors.get_nowait()
                    errors.put_nowait(line.strip())
                except (queue.Empty,queue.Full):
                    pass
    workers = [threading.Thread(target=f,daemon=True) for f in (capture,stderr)]
    for w in workers:
        w.start()
    def snapshot():
        with lock:
            return sorted((r.copy() for r in rows.values()),key=lambda r:-(r['UDP']+r['TCP'])), counters.copy()
    def draw():
        data, counts = snapshot()
        elapsed = max(time.monotonic()-start,0.001)
        now = time.time()
        if os.isatty(1):
            print('\033[2J\033[H',end='')
        print(f'SYSLOGRADAR v{VERSION} | {a.interface} | port {a.port} | {elapsed:.1f}s')
        print(f'{"SOURCE IP":39} {"STATUS":8} {"UDP":>10} {"TCP":>10} {"AGE(s)":>10}')
        for r in data[:50]:
            age=max(0,now-r['last'])
            print(f'{r["source"]:39} {"ACTIVE" if age<=a.idle else "IDLE":8} {r["UDP"]:10} {r["TCP"]:10} {age:10.1f}')
        udp=sum(r['UDP'] for r in data); tcp=sum(r['TCP'] for r in data)
        print(f'Sources: {len(data)} | UDP: {udp} | TCP: {tcp} | Avg PPS: {(udp+tcp)/elapsed:.2f} | {counts}',flush=True)
    cancelled = False
    def terminate(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    try:
        while not done.is_set():
            draw()
            remaining = a.duration-(time.monotonic()-start) if a.duration else a.refresh
            if remaining<=0:
                break
            done.wait(min(a.refresh,remaining))
    except KeyboardInterrupt:
        cancelled = True
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for w in workers:
            w.join(timeout=2)
    draw()
    data, counts = snapshot()
    diagnostics=[]
    while not errors.empty():
        diagnostics.append(errors.get_nowait())
    for line in diagnostics:
        print(line)
    if counters['overflow'] or counters['unparsed']:
        print('[WARN] Incomplete source accounting; inspect counters and capture diagnostics.')
    if a.output_dir:
        out=Path(tempfile.mkdtemp(prefix='scan-',dir=parent))
        report=dict(interface=a.interface,port=a.port,elapsed_seconds=time.monotonic()-start,sources=data,counters=counts,tcpdump_diagnostics=diagnostics,returncode=proc.returncode)
        (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        with (out/'report.csv').open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=['source','UDP','TCP','first','last'])
            writer.writeheader();writer.writerows(data)
        (out/'report.txt').write_text('\n'.join([str(r) for r in data]+[str(counts)]+diagnostics),encoding='utf-8')
        print('Reports:',out)
    if cancelled:
        return 130
    return 0 if proc.returncode in (0,-signal.SIGINT) else 1

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError, MemoryError) as exc:
        raise SystemExit(str(exc))
