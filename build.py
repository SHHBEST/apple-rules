from pathlib import Path
import ipaddress
import re
import subprocess
import tempfile
import fnmatch
import os
import html

ROOT = Path(__file__).resolve().parent
BASE = 'https://ruleset.skk.moe/List'
SOURCES = {
    'apple_services': ('non_ip/apple_services.conf', 20),
    'apple_cn': ('non_ip/apple_cn.conf', 8),
    'apple_intelligence': ('non_ip/apple_intelligence.conf', 5),
    'apple_cdn': ('domainset/apple_cdn.conf', 100),
}
DOMAIN = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z', re.I)
CANARY = '7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe'
V2FLY = 'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data'


def coverage(host, rules):
    return any((kind == 'DOMAIN' and host == value) or
               (kind == 'DOMAIN-SUFFIX' and (host == value or host.endswith('.' + value))) or
               (kind == 'DOMAIN-WILDCARD' and fnmatch.fnmatchcase(host, value))
               for kind, value in rules)


def selected_domains(name, contents):
    pattern = (r'apple\.(?:[a-z]{2,}|(?:com|co)\.[a-z]{2})|(?:appleid|appletv|apple-pay|applewallet|apple-livephotoskit)\.com'
               if name == 'apple' else r'applemusic\.(?:[a-z]{2,}|com\.au)|musickit\.net')
    domains = []
    for line in contents.decode().splitlines():
        parts = line.split('#')[0].lower().split()
        if parts and re.fullmatch(pattern, parts[0]) and parts[1:] in ([], ['@cn']):
            domains.append(('DOMAIN-SUFFIX', parts[0]))
    minimum, required = (60, 'apple.com') if name == 'apple' else (3, 'applemusic.com')
    if len(domains) < minimum or ('DOMAIN-SUFFIX', required) not in domains:
        raise ValueError(f'{name}: incomplete v2fly list')
    return domains


def official_review(rules):
    try:
        page = subprocess.check_output(['curl', '-fsSL', '--proto', '=https', '--max-time', '20',
                                        '--max-filesize', '2000000', 'https://support.apple.com/en-us/101555']).decode()
        hosts = set()
        for cell in re.findall(r'<td[^>]*>(.*?)</td>', page, re.S):
            text = html.unescape(re.sub('<[^>]*>', ' ', cell)).lower()
            hosts.update(re.findall(r'(?<![a-z0-9._*-])(?:[a-z0-9*-]+\.)+[a-z]{2,}(?![a-z0-9.-])', text))
        if len(hosts) < 50:
            return 'Apple 官方清单格式变化，请人工复核。'
        missing = sorted(host for host in hosts if not coverage(host.replace('*', 'sample'), rules))
        return f'官方清单抽查 {len(hosts)} 项，待核对 {len(missing)} 项（不自动纳入第三方服务） ' + ', '.join(f'`{host}`' for host in missing[:30])
    except (subprocess.SubprocessError, UnicodeError):
        return '本次无法读取 Apple 官方清单，跳过辅助检查。'


def fetch(url, output):
    subprocess.run(['curl', '--fail', '--silent', '--show-error', '--proto', '=https', '--retry', '2',
                    '--connect-timeout', '10', '--max-time', '30', '--max-filesize', '500000', '-o', str(output), url], check=True)


def parse_non_ip(name, data):
    result = []
    for number, raw in enumerate(data.decode('utf-8').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        fields = [field.strip() for field in line.split(',')]
        kind = fields[0]
        value = fields[1] if len(fields) > 1 else ''
        if kind in {'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-WILDCARD'}:
            value = value.lower().rstrip('.')
            if len(fields) != 2 or len(value) > 253 or '.' not in value:
                raise ValueError(f'{name}:{number}: invalid domain fields')
            if kind == 'DOMAIN-WILDCARD':
                if (not re.fullmatch(r'[a-z0-9*?.-]+', value) or not re.search(r'[?*]', value)
                        or not DOMAIN.fullmatch(value.replace('*', 'x').replace('?', 'x'))
                        or not DOMAIN.fullmatch('.'.join(value.split('.')[-2:]))):
                    raise ValueError(f'{name}:{number}: invalid wildcard domain')
            elif not DOMAIN.fullmatch(value):
                raise ValueError(f'{name}:{number}: invalid domain')
        elif kind in {'IP-CIDR', 'IP-CIDR6'}:
            network = ipaddress.ip_network(value, strict=False)
            if network.version != (4 if kind == 'IP-CIDR' else 6) or fields[2:] not in ([], ['no-resolve']):
                raise ValueError(f'{name}:{number}: invalid IP rule')
            value = f'{network},no-resolve'
        elif kind == 'PROCESS-NAME':
            if len(fields) != 2 or not re.fullmatch(r'[a-zA-Z0-9_.-]+', value):
                raise ValueError(f'{name}:{number}: invalid process rule')
        else:
            raise ValueError(f'{name}:{number}: unsupported rule type {kind}')
        result.append((kind, value))
    return result


def parse_domainset(name, data):
    result = []
    for number, raw in enumerate(data.decode('utf-8').splitlines(), 1):
        host = raw.strip()
        if not host or host.startswith('#'):
            continue
        kind = 'DOMAIN-SUFFIX' if host.startswith('.') else 'DOMAIN'
        host = host.lstrip('.')
        if not DOMAIN.fullmatch(host):
            raise ValueError(f'{name}:{number}: invalid domain-set entry')
        result.append((kind, host.lower()))
    return result


def main():
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        rules = []
        for name, (path, minimum) in SOURCES.items():
            file = folder / name
            fetch(f'{BASE}/{path}', file)
            contents = file.read_bytes()
            declared = re.search(rb'(?m)^# Size: (\d+)$', contents)
            if not declared or b'# License: AGPL 3.0' not in contents or not contents.rstrip().endswith(b'################## EOF ##################'):
                raise ValueError(f'{name}: unexpected or incomplete source')
            data = parse_domainset(name, contents) if name == 'apple_cdn' else parse_non_ip(name, contents)
            if not minimum <= len(data) <= 5000 or int(declared[1]) != len(data):
                raise ValueError(f'{name}: unexpected rule count ({len(data)})')
            rules.extend(data)
            print(f'{name}: {len(data)} rules')
        for name in ('apple', 'apple-music'):
            file = folder / name
            fetch(f'{V2FLY}/{name}', file)
            rules.extend(selected_domains(name, file.read_bytes()))
    custom = parse_non_ip('custom-apple.list', (ROOT / 'custom-apple.list').read_bytes())
    rules.extend(custom)
    unique = list(dict.fromkeys(rule for rule in rules if rule[1] != CANARY))
    required = ('push.apple.com', 'courier.push.apple.com', 'gateway.push.apple.com', 'icloud-content.com',
                'www.apple.com', 'www.icloud.com', 'api.apple-cloudkit.com', 'apps.apple.com',
                'appstore.com', 's.mzstatic.com', 'apple-relay.cloudflare.com',
                '38-courier.push.apple.com', 'cvws.icloud-content.com', 'applemusic.com', 'musickit.net',
                'cdn.apple-livephotoskit.com', 'app-site-association.networking.apple',
                'token.safebrowsing.apple', 'appldnld.apple.com.edgesuite.net')
    for host in required:
        if not coverage(host, unique):
            raise ValueError(f'missing required Apple coverage: {host}')
    for host in ('netflix.com.edgesuite.net', 'www.digicert.com', 'www.cloudflare.com', 'example.invalid', 'notapple.com'):
        if coverage(host, unique):
            raise ValueError(f'unrelated host captured by Apple: {host}')
    output = [
        '# Apple aggregate rules for Surge',
        '# Generated by GitHub Actions from SukkaW/Surge, v2fly/domain-list-community and custom-apple.list.',
        '# The policy is supplied by the subscriber, normally Apple = DIRECT.',
        '# Do not edit this generated file; edit custom-apple.list instead.',
        '',
    ] + [f'{kind},{value}' for kind, value in unique]
    destination = ROOT / 'dist/apple.list'
    previous = {line for line in destination.read_text().splitlines() if line and not line.startswith('#')} if destination.exists() else set()
    current = {line for line in output if line and not line.startswith('#')}
    if previous and not 0.75 * len(previous) <= len(current) <= 1.65 * len(previous):
        raise ValueError('Apple rule count changed unexpectedly')
    apple_suffixes = {value for kind, value in unique if kind == 'DOMAIN-SUFFIX'}
    domainset_entries = list(dict.fromkeys(
        f'.{value}' if kind == 'DOMAIN-SUFFIX' else value
        for kind, value in unique
        if kind == 'DOMAIN-SUFFIX' or (kind == 'DOMAIN' and value not in apple_suffixes)
    ))
    extra_entries = [f'{kind},{value}' for kind, value in unique if kind not in {'DOMAIN', 'DOMAIN-SUFFIX'}]
    split_rules = parse_domainset('apple-domainset.conf', '\n'.join(domainset_entries).encode()) + parse_non_ip('apple-extra.list', '\n'.join(extra_entries).encode())
    for host in required:
        if not coverage(host, split_rules):
            raise ValueError(f'missing required Apple coverage in DOMAIN-SET split: {host}')
    for host in ('netflix.com.edgesuite.net', 'www.digicert.com', 'www.cloudflare.com', 'example.invalid', 'notapple.com'):
        if coverage(host, split_rules):
            raise ValueError(f'unrelated host captured by Apple DOMAIN-SET split: {host}')
    domainset_output = [
        '# Apple DOMAIN-SET for Surge (O(1) Radix Trie)',
        '# Generated by GitHub Actions from SukkaW/Surge, v2fly/domain-list-community and custom-apple.list.',
        '# Pair with dist/apple-extra.list for wildcard, process and IP rules.',
        '',
    ] + domainset_entries
    extra_output = [
        '# Apple extra non-domain rules for Surge (wildcard, process, IP)',
        '# Generated by GitHub Actions; pair with dist/apple-domainset.conf.',
        '',
    ] + extra_entries
    summary = (f'Apple 共 {len(current)} 条，新增 {len(current - previous)} 条，移除 {len(previous - current)} 条。'
               f'（DOMAIN-SET {len(domainset_entries)} 条 + 扩展规则 {len(extra_entries)} 条）覆盖检查通过。\n\n{official_review(unique)}\n')
    print(summary)
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as report:
            report.write(summary)
    destination.parent.mkdir(exist_ok=True)
    for target, lines in (
        (destination, output),
        (ROOT / 'dist/apple-domainset.conf', domainset_output),
        (ROOT / 'dist/apple-extra.list', extra_output),
    ):
        temp = target.with_suffix('.tmp')
        temp.write_text('\n'.join(lines) + '\n')
        temp.replace(target)
    print(f'apple.list: {len(unique)} unique rules (domainset: {len(domainset_entries)}, extra: {len(extra_entries)})')


if __name__ == '__main__':
    main()
