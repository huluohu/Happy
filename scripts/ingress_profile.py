"""Preflight for this reviewed fixed profile; not a general Docker policy engine."""
import re
from pathlib import Path


def need(value, message):
    if not value:
        raise ValueError(message)


def validate(config):
    try:
        services = config['services']
        ingress, happy = services['ingress'], services['happy']
        need(set(services) == {'happy','ingress'}, 'only the reviewed two-service profile is accepted')
        allowed = {
            'happy': {'build','cap_drop','command','entrypoint','healthcheck','init','logging','mem_limit','networks','pids_limit','ports','read_only','restart','security_opt','stop_grace_period','tmpfs','user','volumes','platform'},
            'ingress': {'build','cap_drop','command','entrypoint','depends_on','environment','labels','mem_limit','networks','pids_limit','ports','profiles','read_only','restart','security_opt','stop_grace_period','stop_signal','user','platform'},
        }
        root = Path(__file__).resolve().parent.parent
        for name,service in [('happy',happy),('ingress',ingress)]:
            need(set(service) <= allowed[name], 'unreviewed privilege/image/namespace service override')
            build = service['build']
            need(set(build) == {'context','dockerfile'} and Path(build['context']).resolve() == root, 'build must use this reviewed local source context')
            need(build['dockerfile'] == ('Dockerfile' if name=='happy' else 'docker/ingress/Dockerfile'), 'unreviewed build source')
            need(service.get('entrypoint') is None, 'entrypoint override forbidden')
            need(service.get('platform') in [None,'linux/arm64','linux/amd64'], 'unreviewed platform')
            need(service.get('security_opt') in [['no-new-privileges:true'],['no-new-privileges=true']], 'only default sandbox plus no-new-privileges accepted')
            need(service.get('cap_drop') == ['ALL'] and service.get('user') == '10001:10001' and service.get('read_only') is True, 'both services require nonroot/read-only/cap-drop')
        need(ingress.get('command') is None, 'adapter command override forbidden')
        need(happy['volumes'] == [{'type':'volume','source':'happy_data','target':'/var/lib/happy','volume':{}}], 'only the owned private state volume is accepted')
        need(config.get('volumes') == {'happy_data':{'name':config['name']+'_happy_data'}}, 'state volume cannot alias host or another project')
        need(happy.get('tmpfs') == ['/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777'], 'unreviewed writable filesystem')
        need(happy.get('logging') == {'driver':'json-file','options':{'max-file':'3','max-size':'10m'}}, 'bounded local logging only')

        raw_port = ingress['environment']['HAPPY_INGRESS_PORT']
        need(isinstance(raw_port,str) and raw_port.isascii() and raw_port.isdigit(), 'canonical numeric ingress port required')
        port = int(raw_port)
        need(str(port) == raw_port and 1024 <= port <= 65535, 'ingress port must be canonical1024..65535')
        need(set(ingress['environment']) == {'HAPPY_INGRESS_PORT'}, 'unreviewed adapter environment')
        command = happy['command']
        need(command.count('-listen') == 1 and command.count('-container-management-network') == 1, 'explicit unique management guard required')
        need(command[command.index('-container-management-network')+1] == '172.30.89.0/24', 'reviewed disjoint management prefix required')
        management = command[command.index('-listen')+1]
        need(management.startswith('127.0.0.1:') and int(management.rsplit(':',1)[1]) != port, 'business port cannot be management port')
        need(command == ['-data','/var/lib/happy','-listen',management,'-container-bind','0.0.0.0:'+management.rsplit(':',1)[1],'-container-management-network','172.30.89.0/24','-password-policy','/var/lib/happy/password-policy.json'], 'unreviewed Happy startup command')
        need(happy['healthcheck']['test'] == ['CMD','/usr/local/bin/happy','-healthcheck','-listen',management], 'only side-effect-free Happy health probe allowed')

        mappings = ingress['ports']
        need(len(mappings) == 1, 'exactly one reviewed ingress publication')
        mapping = mappings[0]
        need(mapping.get('host_ip') == '127.0.0.1' and mapping.get('protocol','tcp') == 'tcp', 'only host127 TCP publication is allowed')
        need(int(mapping['target']) == port and str(mapping['published']) == raw_port, 'host/adapter/Happy port must match')
        need(all(v.get('host_ip') == '127.0.0.1' for v in happy['ports']), 'management must stay host127-only')
        need(ingress.get('user') == '10001:10001' and ingress.get('read_only') is True, 'nonroot/read-only adapter required')
        need(not ingress.get('privileged') and not ingress.get('network_mode'), 'privileged/host/shared network mode forbidden')
        need(ingress.get('cap_drop') == ['ALL'], 'drop all adapter capabilities')
        need(any(v in ['no-new-privileges:true','no-new-privileges=true'] for v in ingress.get('security_opt',[])), 'no-new-privileges required')
        need(0 < int(ingress['pids_limit']) <= 32 and 0 < int(ingress['mem_limit']) <= 64*1024*1024, 'adapter resource bounds required')
        need(not any(ingress.get(k) for k in ['volumes','secrets','configs','command','entrypoint']), 'state/secrets/socket or command override forbidden')
        need(ingress['build']['dockerfile'] == 'docker/ingress/Dockerfile', 'reviewed immutable-target adapter build required')
        links = ingress['networks']
        need(set(links) == {'ingress','ingress_transport'}, 'adapter must not join management or backend network')
        need(links['ingress']['ipv4_address'] == '172.30.87.2' and links['ingress'].get('gw_priority') == 1, 'reviewed publication interface/gateway required')
        need(links['ingress_transport']['ipv4_address'] == '172.30.86.3', 'approved adapter transport source required')
        need(set(happy['networks']) == {'default','business','ingress_transport'}, 'unreviewed Happy network membership')
        for key,address in [('default','172.30.89.2'),('business','172.30.88.2'),('ingress_transport','172.30.86.2')]:
            need(happy['networks'][key]['ipv4_address'] == address, 'reviewed Happy address required')
        networks = config['networks']
        need(networks['business']['internal'] is True and networks['ingress_transport']['internal'] is True, 'internal backend/transport required')
        for key,subnet in [('default','172.30.89.0/24'),('business','172.30.88.0/24'),('ingress_transport','172.30.86.0/24')]:
            need(networks[key]['ipam']['config'][0]['subnet'] == subnet, 'reviewed nonoverlapping subnet required')
        need(networks['ingress'].get('driver_opts',{}).get('com.docker.network.bridge.enable_ip_masquerade') == 'false', 'ingress source masquerading must be disabled; do not collapse into management gateway')
        ipam = networks['ingress']['ipam']['config']
        need(len(ipam) == 1 and ipam[0]['subnet'] == '172.30.87.0/24' and ipam[0]['gateway'] == '172.30.87.1', 'reviewed NAT source gateway required')
    except (KeyError,TypeError,IndexError,AttributeError) as error:
        raise ValueError('incomplete/unreviewed ingress profile') from error


def validate_runtime(engine, compose):
    def version(value):
        match = re.fullmatch(r'v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?',value.strip())
        need(match and not any(v in value.lower() for v in ['-rc','-beta','-alpha','-dev']), 'stable recognizable runtime version required')
        return tuple(int(v or 0) for v in match.groups())
    need(version(engine) >= (28,0,0), 'Docker28+ required for localhost publication isolation')
    need(version(compose) >= (2,33,1), 'Compose2.33.1+ required for gateway priority')
