"""Archive de remise : le code versionné (git archive, donc sans .env, données brutes ni secrets) + les preuves.

    python scripts/package_release.py            # dist/CampusGuard-Sentinel-<commit>.zip et son empreinte SHA-256

Refuse si des fichiers suivis sont modifiés et non commités (l'archive doit correspondre à un commit précis).
"""
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):        # console Windows (cp1252) : jamais d'erreur d'affichage
    try:
        _stream.reconfigure(encoding='utf-8', errors='replace')
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ('.env', 'datasets/raw/', 'datasets/stream/sshd', 'uploads/staging', 'uploads/ready')


def git(*args):
    return subprocess.run(['git', *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def main():
    dirty = [line for line in git('status', '--porcelain', '--untracked-files=no').splitlines()
             if subprocess.run(['git', 'diff', '--quiet', '--ignore-cr-at-eol', '--', line[3:]], cwd=ROOT).returncode]
    if dirty:
        sys.exit('STOP : modifications non commitées :\n  ' + '\n  '.join(dirty))
    commit = git('rev-parse', '--short', 'HEAD')
    out = ROOT / 'dist' / f'CampusGuard-Sentinel-{commit}.zip'
    out.parent.mkdir(exist_ok=True)
    prefix = f'CampusGuard-Sentinel-{commit}/'
    subprocess.run(['git', 'archive', '--format=zip', f'--prefix={prefix}', '-o', str(out), 'HEAD'], cwd=ROOT, check=True)
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
    leaked = [n for n in names if any(n[len(prefix):].startswith(f) and n[len(prefix):] != '.env.example' for f in FORBIDDEN)]
    if leaked:
        out.unlink()
        sys.exit('STOP : fichiers interdits dans l’archive : ' + ', '.join(leaked))
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (out.parent / (out.name + '.sha256')).write_text(f'{digest}  {out.name}\n', encoding='utf-8')
    print(f'{out}  ({out.stat().st_size // 1024} Ko, {len(names)} fichiers)\nSHA-256 {digest}')


if __name__ == '__main__':
    main()
