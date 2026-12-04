#!/usr/bin/env python3
"""Generate ingestion/kibana/sentinel-live.ndjson : 4ᵉ tableau de bord « Attaques SSH en direct ».

Carte des origines des échecs (Kibana Maps, champ geo_point source.geo.location), actions sshd dans le temps,
attaquants et pays, alertes de la règle « Séquence SSH inhabituelle ». Importé APRÈS le fichier principal et de façon
indépendante : une erreur ici ne touche pas les 3 tableaux de bord principaux.

    python scripts/build_kibana_live.py [--check]
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'scripts'))
from app.kibana import ALERTS_DATA_VIEW_ID, DATA_VIEW_ID, DEFAULT_RANGE, LIVE_DASHBOARD, LIVE_VISUALIZATION_IDS, MAP_ID  # noqa: E402
import build_kibana_objects as B  # noqa: E402

OUT = ROOT / 'ingestion' / 'kibana' / 'sentinel-live.ndjson'
SSH = 'service.name : "openssh"'
SSH_FAIL = 'service.name : "openssh" and event.outcome : "failure"'
ACTION_COLORS = {'ssh-login': '#0AA9A0', 'ssh-invalid-user': '#E0691A', 'pam-auth-failure': '#E3A21A',
                 'ssh-reverse-mapping': '#E0344F', 'ssh-disconnect': '#8B9AB5', 'ssh-error': '#6A4CF0',
                 'ssh-too-many-failures': '#B0132D', 'ssh-other': '#C9D1DE'}


def vis(key, *args, **kw):
    B.VISUALIZATION_IDS[key] = LIVE_VISUALIZATION_IDS[key]       # réutilise les gabarits du fichier principal
    return B._visualization(key, *args, **kw)


def dynamic(prop, field='doc_count', **opts):
    return {'type': 'DYNAMIC', 'options': {**opts, 'field': {'name': field, 'origin': 'source'},
                                           'fieldMetaOptions': {'isEnabled': True, 'sigma': 3}}}


def attack_map():
    grid = {
        'sourceDescriptor': {'type': 'ES_GEO_GRID', 'id': 'cg-failures-grid', 'geoField': 'source.geo.location',
                             'metrics': [{'type': 'count', 'label': 'Échecs'}], 'requestType': 'point', 'resolution': 'COARSE',
                             'applyGlobalQuery': True, 'applyGlobalTime': True, 'applyForceRefresh': True,
                             'indexPatternRefName': 'layer_1_source_index_pattern'},
        'style': {'type': 'VECTOR', 'isTimeAware': True, 'properties': {
            'icon': {'type': 'STATIC', 'options': {'value': 'marker'}},
            'fillColor': dynamic('fillColor', color='Reds', type='ORDINAL'),
            'lineColor': {'type': 'STATIC', 'options': {'color': '#FFFFFF'}},
            'lineWidth': {'type': 'STATIC', 'options': {'size': 1}},
            'iconSize': dynamic('iconSize', minSize=6, maxSize=32),
            'iconOrientation': {'type': 'STATIC', 'options': {'orientation': 0}},
            'labelText': {'type': 'STATIC', 'options': {'value': ''}},
            'labelColor': {'type': 'STATIC', 'options': {'color': '#0D1730'}},
            'labelSize': {'type': 'STATIC', 'options': {'size': 12}},
            'labelZoomRange': {'options': {'useLayerZoomRange': True, 'minZoom': 0, 'maxZoom': 24}},
            'labelBorderColor': {'type': 'STATIC', 'options': {'color': '#FFFFFF'}},
            'symbolizeAs': {'options': {'value': 'circle'}},
            'labelBorderSize': {'options': {'size': 'SMALL'}}}},
        'id': 'cg-failures', 'label': 'Échecs de connexion (taille = nombre)', 'minZoom': 0, 'maxZoom': 24, 'alpha': 0.8,
        'visible': True, 'includeInFitToBounds': True, 'type': 'GEOJSON_VECTOR', 'joins': [],
        'query': {'query': 'event.outcome : "failure"', 'language': 'kuery'}}
    base = {'locale': 'autoselect', 'sourceDescriptor': {'type': 'EMS_TMS', 'isAutoSelect': True, 'lightModeDefault': 'road_map_desaturated'},
            'id': 'cg-basemap', 'label': None, 'minZoom': 0, 'maxZoom': 24, 'alpha': 1, 'visible': True,
            'style': {'type': 'EMS_VECTOR_TILE', 'color': ''}, 'includeInFitToBounds': True, 'type': 'EMS_VECTOR_TILE'}
    state = {'zoom': 1.6, 'center': {'lon': 40, 'lat': 25}, 'timeFilters': {'from': DEFAULT_RANGE[0], 'to': DEFAULT_RANGE[1]},
             'refreshConfig': {'isPaused': True, 'interval': 0}, 'query': {'query': '', 'language': 'kuery'}, 'filters': [],
             'settings': {'autoFitToDataBounds': False, 'backgroundColor': '#ffffff', 'disableInteractive': False,
                          'disableTooltipControl': False, 'hideToolbarOverlay': False, 'hideLayerControl': False,
                          'hideViewControl': False, 'initialLocation': 'LAST_SAVED_LOCATION', 'fixedLocation': {'lat': 0, 'lon': 0, 'zoom': 2},
                          'browserLocation': {'zoom': 2}, 'maxZoom': 24, 'minZoom': 0, 'showScaleControl': False,
                          'showSpatialFilters': True, 'showTimesliderToggleButton': True, 'spatialFiltersAlpa': 0.3,
                          'spatialFiltersFillColor': '#DA8B45', 'spatialFiltersLineColor': '#DA8B45'}}
    return {'id': MAP_ID, 'type': 'map', 'typeMigrationVersion': '8.4.0',
            'attributes': {'title': 'Origine des échecs de connexion (GeoIP)',
                           'description': 'Chaque cercle regroupe les échecs d’une zone ; sa taille et sa couleur suivent leur nombre.',
                           'layerListJSON': json.dumps([base, grid], ensure_ascii=False),
                           'mapStateJSON': json.dumps(state), 'uiStateJSON': json.dumps({'isLayerTOCOpen': False, 'openTOCDetails': []})},
            'references': [{'name': 'layer_1_source_index_pattern', 'type': 'index-pattern', 'id': DATA_VIEW_ID}]}


def build():
    A = ALERTS_DATA_VIEW_ID
    objs = [attack_map()]
    objs.append(B._colors(vis(
        'ssh_actions', 'Ce que font les IP sur SSH, dans le temps',
        'Actions classées par Logstash : comptes inexistants, échecs, coupures avant authentification, connexions.', 'area',
        [B._count(), B._date_histogram(), B._terms('3', 'event.action', 'group', 8, label='Action')],
        B._xy('area', mode='stacked', y_title='Lignes sshd', legend='right'), query=SSH), ACTION_COLORS))
    objs.append(vis(
        'ssh_top_ips', 'Attaquants SSH les plus actifs', 'IP en échec et pays (GeoIP) ; IP pseudonymisées, /16 conservé.', 'table',
        [B._count('Échecs'), B._terms('2', 'source.ip', 'bucket', 10, label='IP source'),
         B._terms('3', 'source.geo.country_iso_code', 'bucket', 1, label='Pays')], B.TABLE, query=SSH_FAIL))
    objs.append(B._colors(vis(
        'ssh_countries', 'Pays d’origine des échecs SSH', 'Répartition par pays des IP en échec.', 'pie',
        [B._count(), B._terms('2', 'source.geo.country_iso_code', 'segment', 8, label='Pays')],
        {'type': 'pie', 'addTooltip': True, 'addLegend': True, 'legendPosition': 'right', 'isDonut': True,
         'labels': {'show': True, 'values': True, 'last_level': True, 'truncate': 100}}, query=SSH_FAIL), {}))
    objs.append(vis(
        'ssh_sequences', 'Séquences inhabituelles détectées', 'Alertes de la règle « Séquence SSH inhabituelle » par IP.', 'table',
        [B._count('Alertes'), B._terms('2', 'alert.group', 'bucket', 10, label='IP')], B.TABLE,
        query='rule.id : "ml-sequence-ssh"', data_view=A))
    layout = [('map', MAP_ID, 0, 0, 30, 17), ('visualization', 'ssh_countries', 30, 0, 18, 17),
              ('visualization', 'ssh_actions', 0, 17, 24, 15), ('visualization', 'ssh_top_ips', 24, 17, 12, 15),
              ('visualization', 'ssh_sequences', 36, 17, 12, 15)]
    panels, refs = [], []
    for i, (kind, key, x, y, w, h) in enumerate(layout, start=1):
        cfg = {'enhancements': {}}
        if kind == 'map':
            cfg.update(mapCenter={'lat': 25, 'lon': 40, 'zoom': 1.6}, isLayerTOCOpen=False, hiddenLayers=[])
        panels.append({'version': B.VERSION, 'type': kind, 'gridData': {'x': x, 'y': y, 'w': w, 'h': h, 'i': str(i)},
                       'panelIndex': str(i), 'embeddableConfig': cfg, 'panelRefName': f'panel_{i}'})
        refs.append({'name': f'panel_{i}', 'type': kind, 'id': key if kind == 'map' else LIVE_VISUALIZATION_IDS[key]})
    dash_id, label = LIVE_DASHBOARD
    objs.append({'id': dash_id, 'type': 'dashboard', 'references': refs, 'attributes': {
        'title': f'Sentinel · {label}', 'description': 'Journal sshd réel rejoué : origine des attaques, comportements, séquences détectées.',
        'hits': 0, 'version': 1, 'timeRestore': True, 'timeFrom': 'now-1h', 'timeTo': 'now',
        'refreshInterval': {'pause': False, 'value': 10000},
        'optionsJSON': json.dumps({'useMargins': True, 'syncColors': True, 'syncCursor': True, 'syncTooltips': False, 'hidePanelTitles': False}),
        'panelsJSON': json.dumps(panels),
        'kibanaSavedObjectMeta': {'searchSourceJSON': json.dumps({'query': {'query': '', 'language': 'kuery'}, 'filter': []})}}})
    return objs


def render():
    return ''.join(json.dumps(o, ensure_ascii=False, sort_keys=True) + '\n' for o in build())


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    text = render()
    if ap.parse_args().check:
        sys.exit(0 if OUT.exists() and OUT.read_text(encoding='utf-8').replace('\r\n', '\n') == text else 1)
    OUT.write_text(text, encoding='utf-8', newline='\n')
    print(f'wrote {OUT.relative_to(ROOT)} ({len(build())} objects)')
