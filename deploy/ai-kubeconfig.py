#!/usr/bin/env python3
"""Resolve the exact local connector's administrator kubeconfig; never print credentials."""
import importlib.util
import os
from pathlib import Path
import sys


def main():
    spec = importlib.util.spec_from_file_location('cluster_apps', Path(__file__).with_name('cluster-apps.py'))
    apps = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apps)
    return resolve(apps, sys.argv[1:])


def resolve(apps, args):
    try:
        connector, context, endpoint = args
        c = apps.read_config(apps.resolve_config(connector_id=connector, context=context))
        path = c.get('admin_kubeconfig')
        if not path or not Path(path).is_file():
            raise ValueError('Missing saved kubeconfig')
        os.environ['KUBECONFIG'] = path
        if apps.cluster_details(context) != (c['api'], c['api_ca']) or c['api'] != endpoint.rstrip('/'):
            raise ValueError('Cluster identity changed')
        apps.kubectl(context, 'get', '--raw=/version', '--request-timeout=10s')
        print(path)
    except (apps.SetupError, OSError, ValueError, KeyError, TypeError):
        print('Cannot verify the saved workspace connection. Reconnect this registration in Private AI before retrying.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
