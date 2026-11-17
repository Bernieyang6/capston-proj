"""Fixed semantic request and CPU extraction. Never executes payloads or reads labels."""
import base64
import binascii
import json
import math
import re
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, urlsplit

FIELDS = ('decoded_request_seen', 'hash_crack_request', 'shell_tcp_request',
          'cpu_seen', 'cpu_total_max', 'cpu_user_max')
NAMES = [scope + '_' + name for scope in ('current', 'history') for name in FIELDS]
REQUEST = re.compile(r'"(?:GET|POST|HEAD|PUT|OPTIONS|DELETE|PATCH) ([^\s"]+) HTTP/\d(?:\.\d)?"')


def extract(raw, source):
    logs = raw.get('LogData', {}).get('RawLogData', [])
    text = raw.get('full_log', '') if source == 'wazuh' else (
        logs[0] if len(logs) == 1 and isinstance(logs[0], str) else '')
    out = dict.fromkeys(FIELDS, 0.0)
    audit = dict(request=False, query_values=0, decoded=[], cpu_record=False,
                 invalid_cpu=False, ambiguous_logs=source == 'aminer' and len(logs) != 1)
    match = REQUEST.search(text)
    if match:
        audit['request'] = True
        try:
            pairs = parse_qsl(urlsplit(match[1]).query, keep_blank_values=True, max_num_fields=128)
        except ValueError:
            pairs = []
        for _, value in pairs:
            audit['query_values'] += 1
            if not 1 <= len(value) <= 16384:
                continue
            try:
                command = json.loads(base64.b64decode(value, validate=True).decode('utf-8'))
            except (ValueError, UnicodeError, binascii.Error, RecursionError):
                continue
            if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
                continue
            audit['decoded'].append(command)  # Evidence only; never a model input.
            out['decoded_request_seen'] = 1.0
            executable = PurePosixPath(command[0]).name.lower()
            if executable in {'john', 'hashcat', 'wphashcrack.sh'}:
                out['hash_crack_request'] = 1.0
            if executable in {'bash', 'sh', 'dash', 'zsh', 'ksh'} and '-c' in command:
                body = ' '.join(command[command.index('-c') + 1:])
                if (re.search(r'\bexec\s+\d*<>/dev/tcp/[^\s/;]+/\d+', body)
                        and re.search(r'\b(?:sh|bash)\s+<&\d+', body)
                        and re.search(r'>&\d+', body)):
                    out['shell_tcp_request'] = 1.0
    if text.startswith('{'):
        try:
            doc = json.loads(text)
            cpu = doc.get('system', {}).get('cpu') if isinstance(doc, dict) else None
            if isinstance(cpu, dict):
                audit['cpu_record'] = True
                vals = [cpu.get(k, {}).get('norm', {}).get('pct') for k in ('total', 'user')]
                if all(type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1 for v in vals):
                    out.update(cpu_seen=1.0, cpu_total_max=float(vals[0]), cpu_user_max=float(vals[1]))
                else:
                    audit['invalid_cpu'] = True
        except (ValueError, TypeError, AttributeError):
            pass
    return out, audit


def target_features(seconds, scenario, t):
    """Max/any aggregation: duplicate alerts cannot inflate values; missing => 0."""
    result = []
    for interval in (range(t, t + 1), range(t - 10, t)):
        result.extend(max((seconds.get((scenario, u), {}).get(k, 0.0) for u in interval), default=0.0)
                      for k in FIELDS)
    return result
