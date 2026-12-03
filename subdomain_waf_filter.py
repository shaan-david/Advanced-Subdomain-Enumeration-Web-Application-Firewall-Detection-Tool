#!/usr/bin/env python3
"""Enumerate subdomains, retain HTTP 200 or 302->200, and report hosts with no detected WAF."""
import argparse
import concurrent.futures
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
PRINT_LOCK = threading.Lock()


def log(message):
    with PRINT_LOCK:
        print(message, flush=True)


def run_enum(command, label, output_file):
    log(f"\n[+] Starting {label}: {' '.join(command)}")
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        lines = []
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(f"[{label}] {line}")
                lines.append(line.strip())
        code = proc.wait()
        found = {x.lower().strip().rstrip('.') for x in lines
                 if x and '*' not in x and ' ' not in x and '.' in x}
        output_file.write_text('\n'.join(sorted(found)) + ('\n' if found else ''))
        log(f"[+] {label} finished (exit={code}); candidate lines: {len(found)}")
        return found
    except Exception as exc:
        log(f"[!] {label} failed: {exc}")
        return set()


def probe(host, timeout):
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (compatible; Authorized-Asset-Inventory/1.0)'})
    last_error = None
    for scheme in ('https', 'http'):
        url = f'{scheme}://{host}'
        try:
            response = session.get(url, timeout=timeout, allow_redirects=True,
                                   verify=False, stream=True)
            initial = response.history[0].status_code if response.history else response.status_code
            final = response.status_code
            final_host = (urlparse(response.url).hostname or '').lower()
            # Keep direct 200, or a chain whose first response was 302 and final response is 200.
            accepted = final == 200 and (initial == 200 or initial == 302)
            response.close()
            if accepted:
                route = 'direct-200' if not response.history else f'{initial}->200'
                return host, True, route, response.url
            return host, False, f'initial={initial}, final={final}', response.url
        except requests.RequestException as exc:
            last_error = str(exc).splitlines()[0]
    return host, False, f'connection-error: {last_error}', ''


def waf_check(host, timeout):
    url = f'https://{host}'
    command = ['wafw00f', '-a', url]
    log(f"[WAF] Scanning {host}: {' '.join(command)}")
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        output = (proc.stdout or '') + '\n' + (proc.stderr or '')
        for line in output.splitlines():
            if line.strip():
                log(f"[WAF:{host}] {line.strip()}")
        low = output.lower()
        if 'no waf detected' in low:
            return host, 'NO_WAF'
        if 'is behind' in low or 'waf detected' in low or 'behind a' in low:
            return host, 'WAF_DETECTED'
        return host, 'INCONCLUSIVE'
    except subprocess.TimeoutExpired:
        log(f"[!] WAF scan timed out for {host}")
        return host, 'INCONCLUSIVE'
    except Exception as exc:
        log(f"[!] WAF scan failed for {host}: {exc}")
        return host, 'INCONCLUSIVE'


def main():
    parser = argparse.ArgumentParser(description='Discover subdomains, validate HTTP 200 / 302->200, and filter hosts with no detected WAF.')
    parser.add_argument('-d', '--domain', required=True, help='Root domain you are authorized to assess')
    parser.add_argument('-o', '--output', default='no_waf_accessible.txt', help='Final output file')
    parser.add_argument('-t', '--threads', type=int, default=10, help='Concurrent HTTP/WAF workers (default: 10)')
    parser.add_argument('--timeout', type=int, default=10, help='HTTP timeout in seconds')
    parser.add_argument('--waf-timeout', type=int, default=90, help='Timeout per wafw00f scan')
    parser.add_argument('--wordlist', help='Optional wordlist for amass enum -brute (use only with authorization)')
    args = parser.parse_args()
    domain = args.domain.lower().strip().rstrip('.')

    missing = [tool for tool in ('subfinder', 'wafw00f') if not shutil.which(tool)]
    if missing:
        sys.exit('[!] Missing required tools: ' + ', '.join(missing))
    if not shutil.which('amass'):
        log('[!] amass not found; continuing with subfinder only.')

    work = Path(f'{domain.replace("/", "_")}_subrecon')
    work.mkdir(exist_ok=True)
    log(f'\n[+] Target: {domain}')
    log(f'[+] Working directory: {work.resolve()}')

    subfinder_file = work / 'subfinder.txt'
    amass_file = work / 'amass.txt'
    subfinder = run_enum(['subfinder', '-d', domain, '-all', '-silent'], 'SUBFINDER', subfinder_file)
    amass = set()
    if shutil.which('amass'):
        cmd = ['amass', 'enum', '-passive', '-d', domain]
        if args.wordlist:
            cmd = ['amass', 'enum', '-brute', '-d', domain, '-w', args.wordlist]
        amass = run_enum(cmd, 'AMASS', amass_file)

    candidates = {h for h in (subfinder | amass)
                  if h == domain or h.endswith('.' + domain)}
    candidates.add(domain)
    (work / 'all_subdomains.txt').write_text('\n'.join(sorted(candidates)) + '\n')
    log(f'\n[+] Unique in-scope candidates: {len(candidates)}')

    log('\n[+] Starting HTTP validation (accept direct 200 or 302 -> final 200)...')
    valid = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(probe, host, args.timeout): host for host in sorted(candidates)}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            host, ok, detail, final_url = future.result()
            done += 1
            log(f"[HTTP {done}/{len(candidates)}] {host} => {'VALID' if ok else 'SKIP'} ({detail}) {final_url}")
            if ok:
                valid.append(host)
    (work / 'accessible_200_or_302_to_200.txt').write_text('\n'.join(sorted(valid)) + ('\n' if valid else ''))
    log(f'\n[+] HTTP-valid subdomains: {len(valid)}')

    log('\n[+] Starting individual WAF scans...')
    no_waf, detected, inconclusive = [], [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(waf_check, host, args.waf_timeout): host for host in sorted(valid)}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            host, result = future.result()
            done += 1
            log(f'[WAF {done}/{len(valid)}] {host} => {result}')
            if result == 'NO_WAF':
                no_waf.append(host)
            elif result == 'WAF_DETECTED':
                detected.append(host)
            else:
                inconclusive.append(host)

    Path(args.output).write_text('\n'.join(sorted(no_waf)) + ('\n' if no_waf else ''))
    (work / 'waf_detected.txt').write_text('\n'.join(sorted(detected)) + ('\n' if detected else ''))
    (work / 'waf_inconclusive.txt').write_text('\n'.join(sorted(inconclusive)) + ('\n' if inconclusive else ''))

    log('\n' + '=' * 65)
    log('FINAL RESULTS — ACCESSIBLE SUBDOMAINS WITH NO WAF DETECTED')
    log('=' * 65)
    if no_waf:
        for host in sorted(no_waf):
            log(f'[NO WAF] https://{host}')
    else:
        log('No qualifying subdomains found.')
    log(f'\n[SUMMARY] Candidates: {len(candidates)} | HTTP-valid: {len(valid)} | No WAF: {len(no_waf)} | WAF detected: {len(detected)} | Inconclusive: {len(inconclusive)}')
    log(f'[+] Final list saved to: {Path(args.output).resolve()}')
    log(f'[+] Detailed files saved in: {work.resolve()}')


if __name__ == '__main__':
    main()
