import json
import importlib.util
import os
import subprocess
import sys
from unittest import mock

spec = importlib.util.spec_from_file_location(
    'account_isolation_checker',
    'ai-agent-account-isolation-checker-20260803.py',
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
raw_root = os.path.join('alias', '..', 'profile')
resolved_root = os.path.join(os.sep, 'resolved', 'profile')
with mock.patch.object(checker.os.path, 'realpath', return_value=resolved_root) as realpath:
    assert checker.canonical_root(raw_root) == os.path.normcase(resolved_root)
    realpath.assert_called_once_with(raw_root)

r = subprocess.run(
    [
        sys.executable,
        'ai-agent-account-isolation-checker-20260803.py',
        'examples/profile-a',
        'examples/profile-b',
        '--json',
    ],
    capture_output=True,
    text=True,
)
assert r.returncode == 1, r.stdout
data = json.loads(r.stdout)
assert data['shared_secret_file_count'] == 1
assert data['credential_like_files'] == 2
assert data['files'][0]['entropy_bits_per_byte'] > 0
assert data['duplicates'][0]['entropy_bits_per_byte'] == data['files'][1]['entropy_bits_per_byte']
assert data['remediations'][0]['action'] == 'rotate-or-isolate-duplicate-secret'

r = subprocess.run(
    [
        sys.executable,
        'ai-agent-account-isolation-checker-20260803.py',
        'examples/profile-a',
        'examples/profile-a',
        '--json',
    ],
    capture_output=True,
    text=True,
)
assert r.returncode == 0, r.stdout
data = json.loads(r.stdout)
assert data['credential_like_files'] == 1
assert data['shared_secret_file_count'] == 0
assert data['duplicates'] == []
assert data['remediations'] == []

r = subprocess.run(
    [
        sys.executable,
        'ai-agent-account-isolation-checker-20260803.py',
        'examples/profile-a',
        'examples/profile-b',
        '--min-entropy',
        '2',
    ],
    capture_output=True,
    text=True,
)
assert r.returncode == 1, r.stdout
assert 'high_entropy_file_count=2' in r.stdout

r = subprocess.run(
    [
        sys.executable,
        'ai-agent-account-isolation-checker-20260803.py',
        'examples/profile-a',
        'examples/profile-b',
        '--remediation',
    ],
    capture_output=True,
    text=True,
)
assert r.returncode == 1, r.stdout
assert '# Account isolation remediation plan' in r.stdout
assert 'Rotate the credential' in r.stdout
assert 'examples/profile-b' in r.stdout.replace('\\', '/')

print('self-check passed: detected shared credential-like file, entropy scores, and remediation plan')
