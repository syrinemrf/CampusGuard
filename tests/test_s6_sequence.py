"""S6 (v2) : détection par séquence d'événements par IP — modèle de transitions et recherche du plus proche voisin."""
from datetime import datetime, timezone

import mongomock

from app.alerting import rules as R
from app.alerting.engine import AlertEngine
from app.ml import sequence as S

NORMAL = [['ssh-login:success', 'ssh-disconnect'] * 3,
          ['pam-auth-failure', 'ssh-login:failure', 'ssh-login:success', 'ssh-disconnect'],
          ['ssh-login:success', 'ssh-disconnect', 'ssh-login:success', 'ssh-disconnect']] * 10
PROBE = ['ssh-reverse-mapping', 'ssh-invalid-user', 'ssh-other', 'pam-auth-failure', 'ssh-login:failure',
         'ssh-disconnect:preauth']


def test_token_distinguishes_a_preauth_drop_from_a_normal_logout():
    assert S.token('ssh-disconnect', None, 'Received disconnect from 1.2.3.4: 11: Bye Bye [preauth]') == 'ssh-disconnect:preauth'
    assert S.token('ssh-disconnect', None, 'Received disconnect from 1.2.3.4: 11: disconnected by user') == 'ssh-disconnect'
    assert S.token('ssh-login', 'failure') == 'ssh-login:failure' and S.token(None) == 'ssh-other'


def test_markov_flags_a_slow_probe_after_two_unusual_transitions_and_explains_it():
    det = S.MarkovDetector().fit(NORMAL)
    idx, why = det.stream(PROBE)
    assert idx == 1                                       # dès le 2ᵉ événement, bien avant 5 échecs
    text = S.explain(why)
    assert 'nom d’hôte falsifié' in text and 'compte inexistant' in text
    assert det.stream(NORMAL[1])[0] is None              # une faute de frappe suivie d'une connexion : normal
    assert det.surprise(PROBE) > det.surprise(NORMAL[0])


def test_retrieval_needs_no_training_and_returns_the_nearest_normal_sequence():
    det = S.RetrievalDetector(window=4).fit(NORMAL)
    idx, info = det.stream(PROBE)
    assert idx is not None and info['distance'] > det.threshold
    assert det.stream(NORMAL[0])[0] is None


def test_shipped_model_is_small_and_loads_with_learned_transitions():
    db = mongomock.MongoClient().db
    det = S.load_model(db)
    assert 5 < det.size() < 50 and det.prob(S.START, 'ssh-login:success') > 0.5
    db.ml_models.insert_one({'_id': 'ssh-transitions', 'counts': {S.START: {'ssh-reverse-mapping': 500}}})
    assert S.load_model(db).prob(S.START, 'ssh-reverse-mapping') > 0.5     # le trafic réel enrichit le modèle


def hit(ts, ip, action, outcome='unknown', message=''):
    return {'_source': {'@timestamp': ts, 'source': {'ip': ip}, 'event': {'action': action, 'outcome': outcome}, 'message': message}}


class ES:
    def __init__(self, hits):
        self.hits, self.bodies = hits, []

    def search(self, index, body):
        self.bodies.append(body)
        return {'hits': {'hits': self.hits}}


PROBE_HITS = [hit('2026-12-04T21:58:00Z', '52.80.1.2', 'ssh-reverse-mapping'),
              hit('2026-12-04T21:58:01Z', '52.80.1.2', 'ssh-invalid-user'),
              hit('2026-12-04T21:58:03Z', '52.80.1.2', 'ssh-login', 'failure'),
              hit('2026-12-04T21:58:04Z', '41.230.1.2', 'ssh-login', 'success'),
              hit('2026-12-04T21:59:00Z', '41.230.1.2', 'ssh-disconnect', message='disconnected by user')]
NOW = datetime(2026, 12, 4, 22, 0, tzinfo=timezone.utc)


def test_online_groups_flag_only_the_prober():
    groups = S.online_groups(ES(PROBE_HITS), 'logs-*', {'query': 'service.name:openssh', 'threshold': 2},
                             mongomock.MongoClient().db, NOW.timestamp())
    assert [g['key'] for g in groups] == ['52.80.1.2'] and groups[0]['count'] == 2 and 'compte inexistant' in groups[0]['why']


def test_old_sequences_are_not_alerted_again():
    later = datetime(2026, 12, 4, 23, 0, tzinfo=timezone.utc).timestamp()
    assert S.online_groups(ES(PROBE_HITS), 'logs-*', {'threshold': 2}, mongomock.MongoClient().db, later) == []


def test_sequence_rule_is_a_default_rule_and_raises_an_explained_alert_without_blocking(stores, config):
    rule = R.validate({'id': 'x-seq', 'name': 'Séquence test', 'type': 'sequence', 'window': '1h', 'threshold': 2, 'severity': 'medium',
                       'group_by': '', 'actions': {}})
    assert rule['group_by'] == 'source.ip' and rule['window'] == '15m'
    store = R.RuleStore(stores.db)
    store.seed_defaults()
    for r in store.all():
        store.set_enabled(r['_id'], r['_id'] == 'ml-sequence-ssh', 'test')
    stores.es = ES(PROBE_HITS)
    eng = AlertEngine(stores, config, now=lambda: NOW)
    assert eng.run_once()['created'] == 1
    alert = stores.db.alerts.find_one({'rule_id': 'ml-sequence-ssh'})
    assert alert['group'] == '52.80.1.2' and 'Suite d’événements inhabituelle' in alert['message'] and alert['response'] is None


def test_training_from_history_uses_trusted_ips_only(stores):
    hits = PROBE_HITS + [hit('2026-12-04T21:58:05Z', '52.80.1.2', 'ssh-login', 'success')]
    stores.db.alerts.insert_one({'_id': 'a', 'group': '52.80.1.2'})
    n, size = S.train_from_history(ES(hits), 'logs-*', stores.db)
    assert n == 1                                        # 41.230.1.2 seulement ; l'IP alertée est exclue
    doc = stores.db.ml_models.find_one({'_id': 'ssh-transitions'})
    assert 'ssh-reverse-mapping' not in str(doc['counts'])


def test_the_former_isolation_forest_default_rule_is_retired_on_upgrade(stores):
    stores.db.alert_rules.insert_one({'_id': 'ml-anomaly-ssh', 'builtin': True, 'enabled': True, 'type': 'anomaly'})
    R.RuleStore(stores.db).seed_defaults()
    assert stores.db.alert_rules.find_one({'_id': 'ml-anomaly-ssh'})['enabled'] is False
