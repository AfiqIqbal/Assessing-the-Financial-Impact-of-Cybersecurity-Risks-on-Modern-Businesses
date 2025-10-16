import json
import subprocess
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional


def run_bandit(repo_path: str) -> List[Dict[str, Any]]:
    """
    Run Bandit recursively on the given repo path and return a list of issue dicts.
    Each issue contains: filename, line_number, severity, issue_confidence, test_id, test_name, issue_text.
    """
    repo = Path(repo_path)
    if not repo.exists():
        raise FileNotFoundError(f"Repository path not found: {repo}")

    # Bandit CLI output as JSON
    cmd = [sys.executable, '-m', 'bandit', '-r', str(repo), '-f', 'json', '-q']
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except Exception as e:
        raise RuntimeError(f"Failed to start Bandit: {e}")

    if proc.returncode not in (0, 1):
        # 0 = no issues, 1 = issues found, other = error
        raise RuntimeError(f"Bandit failed (code {proc.returncode}): {proc.stderr}")

    try:
        data = json.loads(proc.stdout or '{}')
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Invalid Bandit JSON output: {e}. Raw: {proc.stdout[:500]}")

    results = data.get('results', [])
    issues = []
    for r in results:
        issues.append({
            'filename': r.get('filename'),
            'line_number': r.get('line_number'),
            'severity': r.get('issue_severity'),
            'confidence': r.get('issue_confidence'),
            'test_id': r.get('test_id'),
            'test_name': r.get('test_name'),
            'issue_text': r.get('issue_text'),
            'code': r.get('code'),
            'more_info': r.get('more_info'),
            'source': 'bandit',
        })
    return issues


def run_pip_audit(repo_path: str) -> List[Dict[str, Any]]:
    """
    Run pip-audit against requirements.txt if present, else return empty list.
    Maps advisories to the normalized issue schema.
    """
    repo = Path(repo_path)
    req = repo / 'requirements.txt'
    if not req.exists():
        return []

    cmd = [sys.executable, '-m', 'pip_audit', '-r', str(req), '-f', 'json']
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except Exception as e:
        raise RuntimeError(f"Failed to start pip-audit: {e}")

    if proc.returncode not in (0, 1):
        # 0 = no vulns, 1 = vulns found, others = error
        raise RuntimeError(f"pip-audit failed (code {proc.returncode}): {proc.stderr}")

    try:
        data = json.loads(proc.stdout or '[]')
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Invalid pip-audit JSON output: {e}. Raw: {proc.stdout[:500]}")

    issues: List[Dict[str, Any]] = []
    # pip-audit JSON: list of objects with 'name','version','vulns' (list)
    if isinstance(data, list):
        for pkg in data:
            name = pkg.get('name')
            version = pkg.get('version')
            for v in pkg.get('vulns', []) or []:
                vid = v.get('id')  # CVE or advisory id
                severity = (v.get('severity') or 'LOW').upper()
                fix_versions = ", ".join(v.get('fix_versions') or [])
                advisory = v.get('advisory') or ''
                issues.append({
                    'filename': str(req),
                    'line_number': None,
                    'severity': severity,
                    'confidence': None,
                    'test_id': vid,
                    'test_name': f"pip-audit: {name} {version}",
                    'issue_text': advisory or f"Vulnerability in {name} {version}. Fix versions: {fix_versions}",
                    'code': None,
                    'more_info': (v.get('references') or [None])[0],
                    'source': 'pip-audit',
                })
    return issues


def run_pylint(repo_path: str) -> List[Dict[str, Any]]:
    """
    Run pylint and parse JSON output. Map messages to normalized schema.
    """
    repo = Path(repo_path)
    cmd = ['pylint', str(repo), '--output-format=json', '--score=n']
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except Exception as e:
        raise RuntimeError(f"Failed to start pylint: {e}")

    # pylint returns non-zero when there are messages; treat any output as parseable
    out = proc.stdout.strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []

    issues: List[Dict[str, Any]] = []
    SEV_MAP = {
        'fatal': 'HIGH',
        'error': 'HIGH',
        'warning': 'MEDIUM',
        'refactor': 'LOW',
        'convention': 'LOW',
        'info': 'LOW',
    }
    for m in data:
        sev = SEV_MAP.get(m.get('type', '').lower(), 'LOW')
        issues.append({
            'filename': m.get('path'),
            'line_number': m.get('line'),
            'severity': sev,
            'confidence': None,
            'test_id': m.get('symbol') or m.get('message-id'),
            'test_name': f"pylint: {m.get('message-id')}",
            'issue_text': m.get('message'),
            'code': None,
            'more_info': None,
            'source': 'pylint',
        })
    return issues


def gather_issues(repo_path: str, use_bandit: bool = True, use_pip_audit: bool = True, use_pylint: bool = True) -> List[Dict[str, Any]]:
    """Run selected analyzers and combine issues."""
    all_issues: List[Dict[str, Any]] = []
    if use_bandit:
        all_issues.extend(run_bandit(repo_path))
    if use_pip_audit:
        try:
            all_issues.extend(run_pip_audit(repo_path))
        except Exception:
            # Continue on pip-audit failures
            pass
    if use_pylint:
        try:
            all_issues.extend(run_pylint(repo_path))
        except Exception:
            pass
    return all_issues
