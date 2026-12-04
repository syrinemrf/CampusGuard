"""Détection par séquence d'événements, par adresse IP (S6, deuxième version du module I).

Une IP n'est pas jugée sur des compteurs (5 échecs en 5 min) mais sur l'ORDRE de ce qu'elle fait :
« sondage de nom → compte inexistant → échec → coupure avant authentification » n'apparaît jamais dans le trafic
normal, alors que « connexion acceptée → déconnexion par l'utilisateur » est banal. Deux détecteurs, tous deux sans
apprentissage lourd (quelques kilo-octets, quelques microsecondes par événement, aucune bibliothèque externe) :

- ``MarkovDetector`` : modèle de transitions entre types d'événements appris sur du trafic normal, dans l'esprit de
  DeepLog (Du et al., CCS 2017) : un événement est suspect s'il ne fait pas partie des suites habituelles de
  l'événement précédent ; une IP est signalée après ``m`` événements suspects récents.
- ``RetrievalDetector`` : sans apprentissage, dans l'esprit de RAPID (No et al., 2023) : la séquence récente de l'IP est
  comparée aux séquences normales connues ; si la plus proche reste loin, l'IP est signalée, et cette séquence normale
  la plus proche sert d'explication.
"""
import math
import re
from collections import Counter, defaultdict, deque

START = '<début>'
PREAUTH = re.compile(r'\[preauth\]|Bye Bye|No more user authentication methods', re.I)
LABELS = {
    'ssh-login:success': 'connexion acceptée', 'ssh-login:failure': 'mot de passe refusé',
    'ssh-invalid-user': 'compte inexistant', 'ssh-reverse-mapping': 'nom d’hôte falsifié (break-in attempt)',
    'pam-auth-failure': 'échec PAM', 'ssh-too-many-failures': 'trop d’échecs', 'ssh-error': 'erreur du protocole',
    'ssh-disconnect': 'déconnexion', 'ssh-disconnect:preauth': 'coupure avant authentification',
    'ssh-other': 'autre', START: 'première apparition',
}


def token(action, outcome=None, message=''):
    """Type d'événement : l'action classée par Logstash, précisée quand l'issue ou le moment changent le sens."""
    action = action or 'ssh-other'
    if action == 'ssh-login':
        return f'ssh-login:{outcome or "unknown"}'
    if action == 'ssh-disconnect' and PREAUTH.search(message or ''):
        return 'ssh-disconnect:preauth'
    return action


def sequences(events):
    """events : dicts (ts, ip, action, outcome, message) → {ip: [(ts, token), …]} dans l'ordre chronologique."""
    out = defaultdict(list)
    for e in sorted(events, key=lambda e: e['ts']):
        if e.get('ip'):
            out[e['ip']].append((e['ts'], token(e.get('action'), e.get('outcome'), e.get('message', ''))))
    return out


class MarkovDetector:
    """Transitions apprises sur du trafic normal. Suspect = suite jamais ou presque jamais vue (probabilité < p_min)."""

    def __init__(self, p_min=0.02, m=2, horizon=10):
        self.p_min, self.m, self.horizon = p_min, m, horizon
        self.counts = defaultdict(Counter)

    def fit(self, seqs):
        for seq in seqs:
            prev = START
            for tok in seq:
                self.counts[prev][tok] += 1
                prev = tok
        return self

    def prob(self, prev, tok):
        row = self.counts.get(prev)
        if not row:
            return 0.0
        return row[tok] / sum(row.values())

    def stream(self, seq):
        """Rejoue la séquence d'une IP ; renvoie l'indice du premier événement qui la fait signaler (ou None) et les
        transitions suspectes qui l'expliquent."""
        recent, prev, why = deque(maxlen=self.horizon), START, []
        for i, tok in enumerate(seq):
            p = self.prob(prev, tok)
            odd = p < self.p_min
            recent.append(odd)
            if odd:
                why.append((prev, tok, round(p, 3)))
            if sum(recent) >= self.m:
                return i, why[-self.m:]
            prev = tok
        return None, why

    def surprise(self, seq):
        """Surprise moyenne (−log p) : score continu pour les courbes précision / rappel."""
        prev, total = START, 0.0
        for tok in seq:
            total += -math.log(max(self.prob(prev, tok), 1e-4))
            prev = tok
        return total / max(len(seq), 1)

    def size(self):
        return sum(len(r) for r in self.counts.values())


def ngrams(seq, n_max=3):
    grams = Counter()
    for n in range(1, n_max + 1):
        for i in range(len(seq) - n + 1):
            grams[' > '.join(seq[i:i + n])] += 1
    return grams


def cosine(a, b):
    num = sum(v * b.get(k, 0) for k, v in a.items())
    den = math.sqrt(sum(v * v for v in a.values())) * math.sqrt(sum(v * v for v in b.values()))
    return num / den if den else 0.0


class RetrievalDetector:
    """Sans apprentissage : banque des fenêtres de 8 événements vues dans le trafic normal ; distance au plus proche."""

    def __init__(self, window=8, threshold=None):
        self.window, self.threshold = window, threshold
        self.bank = []

    def _windows(self, seq):
        """Les fenêtres vues en production : débuts de séquence (1 à window événements) puis fenêtres glissantes."""
        return [seq[max(0, i + 1 - self.window):i + 1] for i in range(len(seq))]

    def fit(self, seqs, quantile=0.99):
        counts = Counter(tuple(w) for s in seqs for w in self._windows(list(s)))
        self.bank = [(w, ngrams(list(w))) for w in counts]
        self.counts = counts
        if self.threshold is None:   # seuil : 99ᵉ centile des distances d'une fenêtre normale aux AUTRES fenêtres normales
            d = sorted(self.distance(list(w), exclude=w if n == 1 else None)[0] for w, n in counts.items() for _ in range(n))
            self.threshold = d[min(len(d) - 1, int(quantile * len(d)))] if d else 0.5
        return self

    def distance(self, seq, exclude=None):
        g = ngrams(seq)
        best, near = 1.0, None
        for w, gw in self.bank:
            if w == exclude:
                continue
            d = 1 - cosine(g, gw)
            if d < best:
                best, near = d, w
        return best, near

    def stream(self, seq):
        for i in range(len(seq)):
            window = seq[max(0, i + 1 - self.window):i + 1]
            d, near = self.distance(window)
            if d > self.threshold:
                return i, {'distance': round(d, 3), 'nearest_normal': list(near) if near else []}
        return None, None


def explain(why):
    """Transitions suspectes → phrase lisible par l'analyste."""
    return '; '.join(f"« {LABELS.get(a, a)} » suivi de « {LABELS.get(b, b)} » (vu {round(p * 100)} % du temps)"
                     for a, b, p in why)


# ---------------------------------------------------------------- dans le worker (règle de type « sequence »)
MODEL_FILE = __import__('pathlib').Path(__file__).with_name('models') / 'ssh_transitions.json'
RECENT_MINUTES = 10
LOOKBACK = 'now-30m'


def load_model(db=None, p_min=0.02, m=2):
    """Modèle livré (journée normale simulée) + transitions apprises sur le trafic réel légitime s'il y en a (MongoDB)."""
    import json
    det = MarkovDetector(p_min=p_min, m=m)
    base = json.loads(MODEL_FILE.read_text(encoding='utf-8'))['counts']
    for a, row in base.items():
        det.counts[a].update(row)
    if db is not None:
        doc = db.ml_models.find_one({'_id': 'ssh-transitions'})
        for a, row in (doc or {}).get('counts', {}).items():
            det.counts[a].update(row)
    return det


def recent_query(rule):
    filters = [{'range': {'@timestamp': {'gte': LOOKBACK}}}, {'exists': {'field': 'source.ip'}}]
    if rule.get('query'):
        filters.append({'query_string': {'query': rule['query'], 'default_field': 'message', 'analyze_wildcard': True}})
    return {'size': 5000, 'sort': [{'@timestamp': 'asc'}], 'query': {'bool': {'filter': filters}},
            '_source': ['@timestamp', 'source.ip', 'event.action', 'event.outcome', 'message']}


def online_groups(es, index, rule, db, now_s):
    """Groupes déclencheurs : IP dont la séquence récente contient au moins m transitions inhabituelles."""
    raw = es.search(index, recent_query(rule))
    per_ip = defaultdict(list)
    for h in raw.get('hits', {}).get('hits', []):
        s = h.get('_source', {})
        ip = (s.get('source') or {}).get('ip')
        ev = s.get('event') or {}
        if ip:
            per_ip[ip].append((s.get('@timestamp'), token(ev.get('action'), ev.get('outcome'), s.get('message', ''))))
    det = load_model(db, m=max(2, int(rule.get('threshold') or 2)))
    cutoff = now_s - RECENT_MINUTES * 60
    out = []
    for ip, items in per_ip.items():
        idx, why = det.stream([t for _, t in items])
        if idx is None or _epoch(items[idx][0]) < cutoff:
            continue
        out.append({'key': ip, 'count': idx + 1, 'value': len(items), 'first': items[0][0], 'last': items[idx][0],
                    'samples': [], 'explain': [{'label': explain([w]), 'value': w[2], 'feature': f'{w[0]}>{w[1]}', 'z': None}
                                               for w in why],
                    'why': explain(why)})
    return sorted(out, key=lambda g: g['count'])


def _epoch(iso):
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(iso).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return 0.0


def train_from_history(es, index, db, days=7):
    """Apprend les transitions des IP de confiance : au moins une connexion réussie, jamais d'alerte ni de blocage."""
    flagged = set(db.alerts.distinct('group')) | set(db.ip_blocks.distinct('ip'))
    body = {'size': 10000, 'sort': [{'@timestamp': 'asc'}], 'query': {'bool': {'filter': [
        {'range': {'@timestamp': {'gte': f'now-{int(days)}d'}}}, {'term': {'service.name': 'openssh'}},
        {'exists': {'field': 'source.ip'}}]}}, '_source': ['@timestamp', 'source.ip', 'event.action', 'event.outcome', 'message']}
    per_ip, ok = defaultdict(list), set()
    for h in es.search(index, body).get('hits', {}).get('hits', []):
        s = h['_source']
        ip, ev = s['source']['ip'], s.get('event') or {}
        per_ip[ip].append(token(ev.get('action'), ev.get('outcome'), s.get('message', '')))
        if ev.get('outcome') == 'success':
            ok.add(ip)
    trusted = [seq for ip, seq in per_ip.items() if ip in ok and ip not in flagged]
    det = MarkovDetector().fit(trusted)
    db.ml_models.replace_one({'_id': 'ssh-transitions'}, {'_id': 'ssh-transitions', 'counts': {a: dict(r) for a, r in det.counts.items()},
                                                         'sequences': len(trusted), 'days': days}, upsert=True)
    return len(trusted), det.size()
