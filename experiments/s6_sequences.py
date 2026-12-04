"""Expérience 3 (S6) : quatre familles de détection, jugées comme un SOC les utilise.

Mêmes données que l'expérience 1 (journal sshd réel LabSZ + campus légitime simulé ; apprentissage sur une autre
journée normale). Chaque méthode lit les événements d'une IP UN PAR UN, dans l'ordre, comme en production, et l'on mesure :
- IP attaquantes trouvées / IP légitimes signalées à tort ;
- précocité : combien d'événements et de secondes l'attaquant a pu produire avant la première alerte ;
- coût : microsecondes de calcul par événement et taille du modèle.

Méthodes : règles du worker ; Isolation Forest sur compteurs (base classique de la littérature) ; modèle de transitions
(esprit DeepLog) ; recherche de la séquence normale la plus proche sans apprentissage (esprit RAPID).
"""
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.ml import anomaly as A  # noqa: E402
from app.ml import sequence as S  # noqa: E402
from app.ml.sshd import parse_line  # noqa: E402
from campus_benign import generate  # noqa: E402

LEGIT_REAL = {'119.137.62.142'}


def load(real_path):
    real = [e for e in (parse_line(x) for x in Path(real_path).read_text(encoding='utf-8', errors='replace').splitlines()) if e]
    test_lines, benign = generate(seed=2026)
    train_lines, _ = generate(seed=7)
    test = real + [e for e in (parse_line(x) for x in test_lines) if e]
    train = [e for e in (parse_line(x) for x in train_lines) if e]
    label = {ip: ('normal' if ip in benign or ip in LEGIT_REAL else 'attack') for ip in {e['ip'] for e in test if e.get('ip')}}
    return test, train, label


def by_ip(events):
    out = defaultdict(list)
    for e in sorted(events, key=lambda e: e['ts']):
        if e.get('ip'):
            out[e['ip']].append(e)
    return out


# ---------------------------------------------------------------- les quatre détecteurs, en flux
def rule_stream(evs):
    win = deque()
    for i, e in enumerate(evs):
        win.append(e)
        while (e['ts'] - win[0]['ts']).total_seconds() > A.WINDOW_S:
            win.popleft()
        fails = sum(x.get('count', 1) for x in win if x['outcome'] == 'failure')
        users = {x['user'] for x in win if x.get('user')}
        if fails >= 5 or len(users) >= 5:
            return i
    return None


def iforest_stream(det, evs, seen):
    """Caractéristiques de la fenêtre de 5 min en cours, recalculées à chaque événement (comme le worker le ferait)."""
    for i, e in enumerate(evs):
        start = int(e['ts'].timestamp()) // A.WINDOW_S
        cur = [x for x in evs[:i + 1] if int(x['ts'].timestamp()) // A.WINDOW_S == start]
        w = A.windows(cur)[0]
        w.vector[-1] = seen.get(e['ip'], 0) + 1
        if det.flags(w.vector[None, :])[0]:
            return i
    return None


def evaluate(name, detect, ips, label, events_by_ip):
    found, false, delays_n, delays_s, cost = set(), set(), [], [], []
    for ip in ips:
        evs = events_by_ip[ip]
        t0 = time.perf_counter()
        idx = detect(ip, evs)
        cost.append((time.perf_counter() - t0) / len(evs))
        if idx is None:
            continue
        if label[ip] == 'attack':
            found.add(ip)
            delays_n.append(idx + 1)
            delays_s.append((evs[idx]['ts'] - evs[0]['ts']).total_seconds())
        else:
            false.add(ip)
    attackers = [ip for ip in ips if label[ip] == 'attack']
    normal = [ip for ip in ips if label[ip] == 'normal']
    tp, fp, fn = len(found), len(false), len(attackers) - len(found)
    p = tp / (tp + fp) if tp + fp else 0
    r = tp / (tp + fn) if tp + fn else 0
    return {'method': name, 'attack_ips_found': tp, 'attack_ips': len(attackers), 'benign_ips_flagged': fp,
            'benign_ips': len(normal), 'precision': round(p, 3), 'recall': round(r, 3),
            'f1': round(2 * p * r / (p + r), 3) if p + r else 0,
            'median_events_before_alert': float(np.median(delays_n)) if delays_n else None,
            'median_seconds_before_alert': float(np.median(delays_s)) if delays_s else None,
            'us_per_event': round(1e6 * float(np.median(cost)), 1)}


def run(real_path):
    test, train, label = load(real_path)
    events_by_ip = by_ip(test)
    ips = sorted(events_by_ip)
    train_seqs = [[S.token(e['action'], e['outcome'], e['message']) for e in evs] for evs in by_ip(train).values()]
    seqs = {ip: [S.token(e['action'], e['outcome'], e['message']) for e in evs] for ip, evs in events_by_ip.items()}

    det_if = A.IsolationDetector(contamination=0.01).fit(A.matrix(A.windows(train)))
    markov = S.MarkovDetector().fit(train_seqs)
    retrieval = S.RetrievalDetector().fit(train_seqs)

    results = [
        evaluate('Règles (seuils du worker)', lambda ip, evs: rule_stream(evs), ips, label, events_by_ip),
        evaluate('Isolation Forest (compteurs par fenêtre)', lambda ip, evs: iforest_stream(det_if, evs, {}), ips, label, events_by_ip),
        evaluate('Transitions (esprit DeepLog)', lambda ip, evs: markov.stream(seqs[ip])[0], ips, label, events_by_ip),
        evaluate('Plus proche séquence normale (esprit RAPID)', lambda ip, evs: retrieval.stream(seqs[ip])[0], ips, label, events_by_ip),
    ]
    sizes = {'Transitions (esprit DeepLog)': f'{markov.size()} transitions',
             'Plus proche séquence normale (esprit RAPID)': f'{len(retrieval.bank)} séquences normales',
             'Isolation Forest (compteurs par fenêtre)': '150 à 200 arbres (scikit-learn)', 'Règles (seuils du worker)': '2 seuils'}
    for r in results:
        r['model'] = sizes[r['method']]

    # exemples d'explications produites, pour le rapport
    examples = []
    for ip in ips:
        if label[ip] != 'attack':
            continue
        idx, why = markov.stream(seqs[ip])
        if idx is not None and rule_stream(events_by_ip[ip]) is None:
            examples.append({'ip': ip, 'events_before_alert': idx + 1, 'why': S.explain(why)})
    false_alarms = []
    for ip in ips:
        if label[ip] == 'normal':
            idx, why = markov.stream(seqs[ip])
            if idx is not None:
                false_alarms.append({'ip': ip, 'why': S.explain(why), 'sequence': seqs[ip][:idx + 1]})
    return {'results': results, 'examples': examples[:4], 'false_alarms': false_alarms[:4],
            'markov_threshold': {'p_min': markov.p_min, 'm': markov.m}, 'retrieval_threshold': round(retrieval.threshold, 3)}


if __name__ == '__main__':
    import json
    out = run(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'datasets/raw/OpenSSH_2k.log')
    for r in out['results']:
        print(json.dumps(r, ensure_ascii=False))
    print(json.dumps(out['examples'], ensure_ascii=False, indent=1)[:1500])
    print(json.dumps(out['false_alarms'], ensure_ascii=False, indent=1)[:1500])
