"""Recette complète en une commande : démarre la stack, prépare les comptes, lance toutes les vérifications et
écrit un récapitulatif dans docs/evidence/RECETTE.md.

    python scripts/run_all.py --password <mot de passe commun des 3 comptes>
    python scripts/run_all.py --password ... --load          # + test de charge Locust (100 utilisateurs, 3 min)
    python scripts/run_all.py --password ... --experiments   # + relance des expériences ML/NLP (S6)
    python scripts/run_all.py --password ... --skip-up       # stack déjà démarrée

Durée : 20 à 30 minutes (40 avec --load). Ne pas utiliser l'application pendant ce temps : le test de reprise arrête
puis relance des services. Chaque étape est indépendante : un échec est noté et la suite continue.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):        # console Windows (cp1252) : jamais d'erreur d'affichage
    try:
        _stream.reconfigure(encoding='utf-8', errors='replace')
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / 'docs/evidence'
PY = sys.executable
STEPS = []


def say(msg):
    print(f'\n=== {msg}', flush=True)


LOGS = EVID / 'logs'


def run(name, cmd, env=None, timeout=1800, quiet=False):
    """Lance une étape ; sa sortie s'affiche ET est gardée dans docs/evidence/logs/<n>.log (diagnostic après coup)."""
    say(name)
    LOGS.mkdir(parents=True, exist_ok=True)
    log = LOGS / f'{len(STEPS) + 1:02d}.log'
    t0 = time.monotonic()
    tail = []
    try:
        with log.open('w', encoding='utf-8') as fh:
            fh.write(f'# {name}\n# {" ".join(map(str, cmd))}\n')
            p = subprocess.Popen(cmd, cwd=ROOT, env={**os.environ, 'PYTHONIOENCODING': 'utf-8', **(env or {})},
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
            deadline = time.monotonic() + timeout
            for line in p.stdout:
                fh.write(line)
                tail = (tail + [line.rstrip()])[-3:]
                if not quiet:
                    print(line, end='', flush=True)
                if time.monotonic() > deadline:
                    p.kill()
                    tail.append(f'délai dépassé ({timeout} s)')
                    break
            ok = p.wait() == 0
    except FileNotFoundError as exc:
        ok, tail = False, [str(exc)]
    secs = round(time.monotonic() - t0)
    fails = [t for t in tail if 'FAIL' in t or 'STOP' in t or 'Error' in t or 'délai' in t]
    STEPS.append({'step': name, 'ok': ok, 'seconds': secs, 'detail': '' if ok else (fails or tail or [''])[-1][:160],
                  'log': str(log.relative_to(ROOT))})
    print(f"--> {'OK' if ok else 'ÉCHEC'} ({secs} s) — journal : {log.relative_to(ROOT)}", flush=True)
    return ok


def unblock_all():
    """Les tests attaquent volontairement la page de connexion : l'auto-protection bloque alors la machine de test."""
    run('Levée des blocages créés par les tests', ['docker', 'compose', 'exec', '-T', 'webapp', 'flask', '--app', 'app.main',
                                                   'unblock-ip', '--all'], timeout=120)


def dc(*args, **kw):
    return subprocess.run(['docker', 'compose', *args], cwd=ROOT, capture_output=True, text=True, **kw)


def services_state():
    out = dc('--profile', 'stream', 'ps', '-a', '--format', 'json').stdout.strip()
    rows = json.loads(out) if out.startswith('[') else [json.loads(line) for line in out.splitlines() if line.strip()]
    return {r['Service']: (r.get('State'), r.get('Health') or '', r.get('ExitCode')) for r in rows}


def wait_healthy(names, timeout=1200):
    say('Attente des services : ' + ', '.join(names))
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        st = services_state()
        missing = [n for n in names if st.get(n, (None, '', None))[1] not in ('healthy', '')
                   or st.get(n, (None,))[0] != 'running']
        if not missing:
            print(f'--> prêts en {round(time.monotonic() - t0)} s', flush=True)
            return True
        time.sleep(10)
    print('--> encore en attente : ' + ', '.join(missing), flush=True)
    return False


def preflight():
    say('Vérifications préalables')
    if not shutil.which('docker') or subprocess.run(['docker', 'info'], capture_output=True).returncode != 0:
        sys.exit('STOP : Docker ne répond pas. Ouvrez Docker Desktop et attendez « Engine running ».')
    env = ROOT / '.env'
    if not env.exists():
        import secrets
        text = (ROOT / '.env.example').read_text(encoding='utf-8')
        text = text.replace('FLASK_SECRET_KEY=change-this-with-a-random-secret', f'FLASK_SECRET_KEY={secrets.token_hex(32)}')
        env.write_text(text, encoding='utf-8')
        print('.env créé depuis .env.example (clé secrète aléatoire).')
    missing = []
    for mod in ('requests', 'simple_websocket', 'yaml', 'pytest'):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        sys.exit(f'STOP : modules Python absents ({", ".join(missing)}). Lancez : python -m pip install -r requirements-dev.txt')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--password', required=True, help='mot de passe donné aux comptes admin, analyste et auditeur (≥ 12 caractères)')
    ap.add_argument('--skip-up', action='store_true')
    ap.add_argument('--load', action='store_true')
    ap.add_argument('--experiments', action='store_true')
    a = ap.parse_args(argv)
    if len(a.password) < 12:
        sys.exit('STOP : mot de passe de 12 caractères minimum.')
    preflight()
    sys.path.insert(0, str(ROOT / 'scripts'))
    from verify_s3 import default_es_url
    es = default_es_url()
    EVID.mkdir(parents=True, exist_ok=True)

    run('Tests automatisés (pytest, couverture)', [PY, '-m', 'pytest', '-q', '--cov=app', '--cov-report=term',
                                                   '--cov-report=html:docs/evidence/coverage'], timeout=900)
    if not a.skip_up:
        run('Construction et démarrage de la stack', ['docker', 'compose', 'up', '-d', '--build'], timeout=2400)
    core = ['elasticsearch', 'mongodb', 'redis', 'logstash', 'kibana', 'webapp', 'alert-worker', 'mailpit']
    STEPS.append({'step': 'Services principaux sains', 'ok': wait_healthy(core), 'seconds': None, 'detail': ''})
    if not a.skip_up:
        run('Profil temps réel (Kafka, Filebeat)', ['docker', 'compose', '--profile', 'stream', 'up', '-d'], timeout=900)
    STEPS.append({'step': 'Kafka et Filebeat démarrés', 'ok': wait_healthy(['kafka', 'filebeat'], 600), 'seconds': None, 'detail': ''})

    for user in ('admin', 'analyste', 'auditeur'):
        run(f'Mot de passe du compte {user}', ['docker', 'compose', 'exec', '-T', 'webapp', 'flask', '--app', 'app.main',
                                               'set-password', user, '--password', a.password], timeout=120, quiet=True)

    pw = a.password
    run('verify_core (socle ELK, MongoDB, Redis, Flask)', [PY, 'scripts/verify_core.py', '--elasticsearch-url', es])
    run('verify_s2 (upload → Logstash → recherche → export)', [PY, 'scripts/verify_s2.py', '--username', 'analyste',
                                                                '--password', pw, '--evidence', 'docs/evidence/verify_s2.json'])
    run('verify_s3 (Kibana, centre de pilotage)', [PY, 'scripts/verify_s3.py', '--app-url', 'http://localhost:8000',
                                                    '--username', 'analyste', '--password', pw, '--evidence', 'docs/evidence/verify_s3.json'])
    run('verify_s4 (alertes, e-mail, webhook, blocage)', [PY, 'scripts/verify_s4.py', '--username', 'admin', '--password', pw,
                                                           '--evidence', 'docs/evidence/verify_s4.json'])
    run('verify_s5 (temps réel, WebSocket, latence, rapport)', [PY, 'scripts/verify_s5.py', '--password', pw,
                                                                 '--admin-password', pw, '--evidence'])
    unblock_all()
    run('Tests de reprise (Redis, worker, Elasticsearch, Kafka)', [PY, 'scripts/recovery_check.py', '--password', pw,
                                                                   '--kafka', '--evidence'], timeout=1500)
    if a.load and not shutil.which('locust'):
        STEPS.append({'step': 'Test de charge Locust', 'ok': False, 'seconds': None,
                      'detail': 'locust absent : python -m pip install locust==2.37.10'})
    elif a.load:
        if run('Webapp sans limiteur de débit (test de charge)', ['docker', 'compose', 'up', '-d', 'webapp'],
               env={'API_RATE_LIMIT_PER_MIN': '0'}) and wait_healthy(['webapp'], 300):
            run('Test de charge Locust (100 utilisateurs, 3 min)',
                ['locust', '-f', 'tests/perf/locustfile.py', '--host', 'http://localhost:8000', '--headless', '-u', '100',
                 '-r', '10', '-t', '3m', '--csv', 'docs/evidence/load', '--html', 'docs/evidence/load_report.html',
                 '--only-summary'], env={'SENTINEL_PASSWORD': pw}, timeout=600)
        run('Webapp avec limiteur rétabli', ['docker', 'compose', 'up', '-d', 'webapp'])
    # En dernier : la force brute volontaire sur la page de connexion fait bloquer la machine de test 15 minutes.
    unblock_all()
    run('Tests de sécurité', [PY, 'scripts/security_check.py', '--analyst-password', pw, '--auditor-password', pw,
                              '--rate', '--evidence'])
    unblock_all()
    if a.experiments:
        run('Expériences ML/NLP (S6)', [PY, 'experiments/run_s6.py'], timeout=1800)

    passed = sum(1 for s in STEPS if s['ok'])
    now = datetime.now(timezone.utc)
    lines = [f'# Recette du {now:%d/%m/%Y %H:%M} UTC', '', f'{passed}/{len(STEPS)} étapes réussies.', '',
             '| Étape | Résultat | Durée |', '|---|---|---|']
    lines += [f"| {s['step']} | {'réussie' if s['ok'] else 'échec : ' + (s['detail'] or '') + ' (' + s.get('log', '') + ')'} | "
              f"{'' if s['seconds'] is None else str(s['seconds']) + ' s'} |" for s in STEPS]
    lines += ['', 'Preuves détaillées : fichiers JSON de ce dossier ; couverture : `coverage/index.html`.']
    (EVID / 'RECETTE.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n' + '\n'.join(lines))
    return 0 if passed == len(STEPS) else 1


if __name__ == '__main__':
    raise SystemExit(main())
