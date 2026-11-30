'''
fuzz.py -- Automated fuzz testing for 10 Python methods of SLI-KUBE / KubeSec.

How it works
------------
For each target method we generate many random / malformed inputs
(random strings, ints, floats, None, deeply nested dicts and lists,
non-string dictionary keys, random YAML text written to temp files, ...)
and call the method. Any uncaught exception is recorded as a bug.

Outputs
-------
  fuzz_report.csv  -- one row per unique crash (method, exception, input sample)
  fuzz.log         -- full run log
  console summary  -- printed at the end (visible in GitHub Actions)

Run locally:   python fuzz.py            (optional:  python fuzz.py <iterations> <seed>)
The script exits 0 so CI stays green while still reporting bugs;
set FUZZ_FAIL_ON_BUG=1 to make CI fail when a crash is found.
'''
import csv
import os
import random
import string
import sys
import tempfile
import traceback
import logging

# Keep the forensics log separate from the fuzz run
os.environ.setdefault('SLIKUBE_FORENSICS_LOG', 'forensics_fuzz.log')

import parser
import scanner
import graphtaint

ITERATIONS = int(sys.argv[1]) if len(sys.argv) > 1 else 300
SEED       = int(sys.argv[2]) if len(sys.argv) > 2 else 2026
REPORT_CSV = 'fuzz_report.csv'

logging.basicConfig(filename='fuzz.log', filemode='w', level=logging.INFO,
                    format='%(asctime)s | %(levelname)s | %(message)s')
log = logging.getLogger('fuzz')
rng = random.Random(SEED)

# ----------------------------------------------------------------------------
# Random input generators
# ----------------------------------------------------------------------------
INTERESTING_STRINGS = ['', ' ', 'helm', 'values', 'chart', 'password', 'username', 'token',
                       'kind', 'apiVersion', 'Secret', 'ConfigMap', '.github/workflows',
                       'app.kubernetes.io/name', '{{ .Values.x }}', '\x00', '\n\n',
                       'ü¥€漢字', '../../etc/passwd', 'a' * 5000, '-----BEGIN RSA PRIVATE KEY-----']


def rand_str(max_len=20):
    if rng.random() < 0.3:
        return rng.choice(INTERESTING_STRINGS)
    alphabet = string.printable + 'üé漢€'
    return ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, max_len)))


def rand_scalar():
    return rng.choice([
        rand_str(), rand_str(), rng.randint(-10**9, 10**9), rng.random() * 1e6,
        None, True, False, float('nan'), b'bytes', (1, 2), 0, -1,
    ])


def rand_key():
    # Real YAML allows non-string keys (ints, bools, None, floats) -- a key source of bugs
    return rng.choice([rand_str(10), rand_str(10), rand_str(10), rng.randint(0, 50),
                       None, True, 3.14])


def rand_obj(depth=0):
    if depth > 4 or rng.random() < 0.3:
        return rand_scalar()
    if rng.random() < 0.5:
        return {rand_key(): rand_obj(depth + 1) for _ in range(rng.randint(0, 5))}
    return [rand_obj(depth + 1) for _ in range(rng.randint(0, 5))]


def deep_nest(n):
    obj = 'leaf'
    for _ in range(n):
        obj = {'k': obj}
    return obj


def rand_yaml_text():
    templates = [
        'apiVersion: v1\nkind: {kind}\nmetadata:\n  name: {name}\ndata:\n  password: {val}\n',
        'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: {name}\n    securityContext:\n      privileged: {val}\n',
        '---\n{name}: {val}\n---\n- {kind}\n- {val}\n',
        '{name}: [{val}, {kind}\n',              # unclosed bracket
        'key: value\nkey: value2\n',             # duplicate key
        '? [a, b]\n: complex-key\n',             # complex (non-string) key
        '{name}:\n\t- tab-indented\n',           # tabs are illegal in YAML indentation
        '1: one\n2: two\ntrue: yes\n',           # non-string keys
    ]
    t = rng.choice(templates)
    try:
        text = t.format(kind=rand_str(8), name=rand_str(8), val=rand_str(12))
    except Exception:
        text = t
    if rng.random() < 0.3:
        text = ''.join(rng.choice(string.printable) for _ in range(rng.randint(0, 300)))
    return text


def write_temp_yaml(text, binary=False):
    fd, path = tempfile.mkstemp(suffix='.yaml')
    with os.fdopen(fd, 'wb' if binary else 'w', **({} if binary else {'encoding': 'utf-8', 'errors': 'surrogatepass'})) as f:
        f.write(text)
    return path


# ----------------------------------------------------------------------------
# Fuzz targets (10 methods)
# ----------------------------------------------------------------------------
def fuzz_keyMiner():
    obj = deep_nest(rng.choice([5, 50, 2000])) if rng.random() < 0.1 else rand_obj()
    val = rng.choice(['leaf', rand_scalar()])
    return (obj, val), lambda: parser.keyMiner(obj, val)


def fuzz_getKeyRecursively():
    obj = rand_obj()
    return (obj,), lambda: parser.getKeyRecursively(obj, [])


def fuzz_getValuesRecursively():
    obj = deep_nest(rng.choice([5, 2000])) if rng.random() < 0.1 else rand_obj()
    return (obj,), lambda: list(parser.getValuesRecursively(obj))


def fuzz_checkIfValidHelm():
    arg = rng.choice([rand_str(), rand_str(), rand_scalar()])
    return (arg,), lambda: parser.checkIfValidHelm(arg)


def fuzz_getSingleDict4MultiDocs():
    docs = [rng.choice([rand_obj(), [], [rand_obj()], {rand_key(): rand_scalar()}, None])
            for _ in range(rng.randint(0, 4))]
    return (docs,), lambda: parser.getSingleDict4MultiDocs(docs)


def fuzz_find_json_path_keys():
    obj = rand_obj()
    return (obj,), lambda: parser.find_json_path_keys(obj)


def fuzz_loadMultiYAML():
    if rng.random() < 0.1:
        raw = bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 200)))
        path = write_temp_yaml(raw, binary=True)
        sample = repr(raw[:60])
    else:
        text = rand_yaml_text()
        path = write_temp_yaml(text)
        sample = text[:120]

    def call():
        try:
            return parser.loadMultiYAML(path)
        finally:
            os.remove(path)
    return (sample,), call


def fuzz_checkIfValidSecret():
    arg = rng.choice([rand_str(), rand_scalar()])
    return (arg,), lambda: scanner.checkIfValidSecret(arg)


def fuzz_scanForSecrets():
    obj = rng.choice([rand_obj(), {'password': rand_str(), 'username': rand_scalar(),
                                   rand_key(): {'token': rand_obj()}}])
    return (obj,), lambda: scanner.scanForSecrets(obj)


def fuzz_constructHelmString():
    size = rng.choice([3, 3, 3, 2, 4])
    tup = tuple(rng.choice([rand_str(), rand_scalar()]) for _ in range(size))
    return (tup,), lambda: graphtaint.constructHelmString(tup)


TARGETS = [
    ('parser.keyMiner',                 fuzz_keyMiner),
    ('parser.getKeyRecursively',        fuzz_getKeyRecursively),
    ('parser.getValuesRecursively',     fuzz_getValuesRecursively),
    ('parser.checkIfValidHelm',         fuzz_checkIfValidHelm),
    ('parser.getSingleDict4MultiDocs',  fuzz_getSingleDict4MultiDocs),
    ('parser.find_json_path_keys',      fuzz_find_json_path_keys),
    ('parser.loadMultiYAML',            fuzz_loadMultiYAML),
    ('scanner.checkIfValidSecret',      fuzz_checkIfValidSecret),
    ('scanner.scanForSecrets',          fuzz_scanForSecrets),
    ('graphtaint.constructHelmString',  fuzz_constructHelmString),
]


def short(x, n=150):
    # repr() itself can crash on the deeply nested inputs we generate
    # (RecursionError on Python 3.11), so guard it.
    try:
        s = repr(x)
    except Exception as e:
        return f'<input too deeply nested to print: {type(e).__name__}>'
    return s if len(s) <= n else s[:n] + '...'


def check_main_importable(bugs):
    '''Extra smoke check: can the CLI entry point even be imported?'''
    try:
        import main  # noqa: F401
        log.info('main.py imports cleanly')
    except Exception as e:
        bugs[('main (import)', type(e).__name__, str(e)[:100])] = {
            'method': 'main (import)', 'exception': type(e).__name__, 'message': str(e)[:200],
            'count': 1, 'sample_input': 'import main', 'location': ''}


def run():
    print(f'Fuzzing {len(TARGETS)} methods, {ITERATIONS} iterations each, seed={SEED}')
    log.info('Fuzz run started: methods=%d iterations=%d seed=%d', len(TARGETS), ITERATIONS, SEED)
    bugs = {}          # (method, exc type, location) -> info
    stats = {}
    devnull = open(os.devnull, 'w')
    for name, gen in TARGETS:
        crashes = 0
        for _ in range(ITERATIONS):
            args, call = gen()
            real_stdout = sys.stdout
            sys.stdout = devnull                 # the project prints a lot; silence it
            try:
                call()
            except Exception as e:               # RecursionError is a RuntimeError subclass
                crashes += 1
                tb = traceback.extract_tb(e.__traceback__)[-1]
                loc = f'{os.path.basename(tb.filename)}:{tb.lineno}'
                key = (name, type(e).__name__, loc)
                if key not in bugs:
                    bugs[key] = {'method': name, 'exception': type(e).__name__,
                                 'message': str(e)[:200], 'count': 0,
                                 'sample_input': short(args), 'location': loc}
                    log.error('BUG %s -> %s at %s: %s | input=%s', name, type(e).__name__,
                              loc, str(e)[:200], short(args))
                bugs[key]['count'] += 1
            finally:
                sys.stdout = real_stdout
        stats[name] = crashes
        print(f'  {name:35s} crashing inputs: {crashes}/{ITERATIONS}')
        log.info('%s finished: crashing_inputs=%d/%d', name, crashes, ITERATIONS)
    devnull.close()

    check_main_importable(bugs)

    with open(REPORT_CSV, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['method', 'exception', 'location', 'count', 'message', 'sample_input'])
        w.writeheader()
        for b in bugs.values():
            w.writerow({k: b[k] for k in w.fieldnames})

    print(f'\n{len(bugs)} unique bug(s) found. Details in {REPORT_CSV} and fuzz.log')
    for b in bugs.values():
        print(f"  [BUG] {b['method']}: {b['exception']} at {b['location']} -- {b['message'][:90]}")
    log.info('Fuzz run finished: unique_bugs=%d', len(bugs))

    if os.environ.get('FUZZ_FAIL_ON_BUG') == '1' and bugs:
        sys.exit(1)


if __name__ == '__main__':
    run()
