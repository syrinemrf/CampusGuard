"""Construit le modèle de transitions livré avec l'application (app/ml/models/ssh_transitions.json).

Appris sur une journée de trafic SSH normal de campus (campus_benign, graine 7 : la journée d'apprentissage de
l'expérience S6). En exploitation, la commande « flask --app app.main train-sequence-model » le complète avec les
sessions réelles des comptes légitimes.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from app.ml import sequence as S  # noqa: E402
from app.ml.sshd import parse_line  # noqa: E402
from campus_benign import generate  # noqa: E402

if __name__ == '__main__':
    lines, _ = generate(seed=7)
    seqs = S.sequences([e for e in map(parse_line, lines) if e])
    model = S.MarkovDetector().fit([[t for _, t in v] for v in seqs.values()])
    out = ROOT / 'app/ml/models/ssh_transitions.json'
    out.write_text(json.dumps({'source': 'campus_benign seed=7 (journée normale simulée)', 'sequences': len(seqs),
                               'counts': {a: dict(r) for a, r in model.counts.items()}}, ensure_ascii=False, indent=1),
                   encoding='utf-8')
    print(out, model.size(), 'transitions')
