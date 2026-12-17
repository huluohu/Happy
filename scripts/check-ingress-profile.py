"""Read-only fixed-profile preflight. Does not build, start or reconfigure Docker."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from ingress_profile import validate, validate_runtime


def output(arguments):
    return subprocess.check_output(arguments,timeout=30,text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stdin',action='store_true',help='validate supplied Compose JSON offline, without Docker runtime checks')
    args = parser.parse_args()
    if args.stdin:
        raw = sys.stdin.buffer.read((1<<20)+1)
        if len(raw) > 1<<20:
            raise ValueError('profile JSON exceeds1MiB')
        config = json.loads(raw)
    else:
        root = Path(__file__).resolve().parent.parent
        config = json.loads(output(['docker','compose','--project-directory',str(root),'--profile','loopback-ingress',
            '-f',str(root/'docker/compose/source.yml'),'-f',str(root/'docker/compose/compat/network-demo.yml'),
            '-f',str(root/'docker/compose/compat/ingress.yml'),'config','--format','json']))
    validate(config)
    if args.stdin:
        print('PASS: reviewed fixed loopback profile configuration only; Docker runtime not checked, no application approval granted')
        return
    validate_runtime(output(['docker','version','--format','{{.Server.Version}}']).strip(),
                     output(['docker','compose','version','--short']).strip())
    print('PASS: reviewed fixed loopback profile and supported runtime; no resources created, no application approval granted')


if __name__ == '__main__':
    try:
        main()
    except ValueError as error:
        sys.exit('Ingress preflight refused: '+str(error))
