"""Trusted local operator helper. No shell evaluation of a downloaded profile."""
import base64
import configparser
import ctypes
import errno
import platform
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import fcntl
import re
import secrets
import stat
import struct
import socket
import shutil
import subprocess
import sys

PATH = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin'
GPU_UUID = re.compile(r'GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z')
GPU_GROUPS = {'video', 'render', 'tunnelbun-gpu'}
SCRATCH_DIRS = ('/tmp/tunnelbun-scratch', '/var/tmp/tunnelbun-scratch')
SCRATCH_INODES = 65536
RESOURCE_BOUNDS = {
    '--cpu-percent': (1, 64000), '--memory-mib': (128, 1048576),
    '--tasks-max': (16, 4096), '--scratch-mib': (16, 65536),
    '--shm-mib': (16, 65536), '--state-mib': (64, 1048576),
}
RESOURCE_DEFAULTS = {'--cpu-percent': 400, '--memory-mib': 4096,
                     '--tasks-max': 512, '--scratch-mib': 256, '--shm-mib': 1024}


def resource_limits(resources):
    if not isinstance(resources, dict) or any(
            k not in RESOURCE_BOUNDS or type(v) is not int or not RESOURCE_BOUNDS[k][0] <= v <= RESOURCE_BOUNDS[k][1]
            for k, v in resources.items()):
        raise ValueError('Invalid resource limits')
    result = dict(RESOURCE_DEFAULTS, **resources)
    for key in ('--scratch-mib','--shm-mib'):
        if key not in resources: result[key]=min(result[key],result['--memory-mib'])
    # Scratch and shared memory are charged to MemoryMax; do not reserve RAM up front.
    if result['--scratch-mib'] > result['--memory-mib'] or result['--shm-mib'] > result['--memory-mib']:
        raise ValueError('Scratch and shared memory limits cannot exceed the RAM limit')
    return result


def landlock_abi():
    if platform.machine() not in ('x86_64', 'aarch64'):
        raise ValueError('Filesystem confinement requires Linux AMD64 or ARM64')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    abi = libc.syscall(ctypes.c_long(444), ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1))
    if abi < 0:
        raise OSError(ctypes.get_errno(), 'Landlock is unavailable')
    return abi


def require_confinement(policy):
    ipc = policy.get('ipc', 'strict')
    if ipc not in ('strict', 'private'):
        raise ValueError('Invalid IPC policy')
    minimum = 9 if ipc == 'private' else 3
    if landlock_abi() < minimum:
        raise ValueError(f'Landlock ABI {minimum} or newer is required for {ipc} IPC; no insecure fallback')


def systemd_version():
    result = run('/usr/bin/systemctl', '--version', stdout=subprocess.PIPE).stdout.decode()
    match = re.match(r'systemd ([0-9]+)\b', result)
    if not match: raise ValueError('Unable to determine systemd version')
    return int(match[1])


def require_host_support(policy):
    require_confinement(policy)
    controllers=Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()
    if not {'cpu','memory','pids'}.issubset(controllers):
        raise ValueError('Managed workloads require cgroup v2 CPU, memory and process controllers')
    if '--state-mib' in policy.get('resources', {}) and systemd_version() < 258:
        raise ValueError('Persistent state quota requires systemd 258+ and an enabled project-quota filesystem')


def run(*args, **kw):
    return subprocess.run(args, check=True, timeout=kw.pop("timeout",15), **kw)

# Reject overlapping special routes, not just networks entirely inside them.
SPECIAL = tuple(map(ipaddress.ip_network, ('0.0.0.0/8','127.0.0.0/8','169.254.0.0/16','224.0.0.0/4','240.0.0.0/4','::/128','::1/128','::ffff:0:0/96','fe80::/10','ff00::/8')))
def forbidden(n):
    return n.prefixlen == 0 or any(n.version == x.version and n.overlaps(x) for x in SPECIAL)

def profile(text):
    c = configparser.ConfigParser(interpolation=None, strict=True, delimiters=('=',), comment_prefixes=('#',';'))
    c.optionxform = str
    c.read_string(text)
    if set(c.sections()) != {'Interface','Peer'} or c.defaults():
        raise ValueError('Expected one Tunnelbun gateway profile')
    a,p = c['Interface'],c['Peer']
    if set(a)-{'PrivateKey','Address','DNS'} or set(p)-{'PublicKey','Endpoint','AllowedIPs','PersistentKeepalive'}:
        raise ValueError('Unsupported WireGuard settings (hooks are not accepted)')
    for k in (a['PrivateKey'],p['PublicKey']):
        if len(base64.b64decode(k,validate=True))!=32: raise ValueError('Invalid key')
    addresses=[ipaddress.ip_interface(x.strip()) for x in a['Address'].split(',')]
    routes=[ipaddress.ip_network(x.strip()) for x in p['AllowedIPs'].split(',')]
    if not addresses or not routes or any(x.network.prefixlen!=x.max_prefixlen or forbidden(x.network) or getattr(x.ip, "scope_id", None) is not None for x in addresses): raise ValueError('Invalid assigned addresses')
    if any(forbidden(x) for x in routes): raise ValueError('Default, multicast, link-local and loopback routes are not supported')
    if len(addresses)>2 or len({x.version for x in addresses})!=len(addresses) or len(routes)>32 or len(set(routes))!=len(routes): raise ValueError('Expected one address per family and at most 32 distinct routes')
    dns=[ipaddress.ip_address(x.strip()) for x in a.get('DNS','').split(',') if x.strip()]
    if any(getattr(x, "scope_id", None) is not None or not any(x.version==n.version and x in n for n in routes) for x in dns): raise ValueError('DNS must be reachable through the VPN')
    if len(dns)>3 or len(set(dns))!=len(dns): raise ValueError('At most three distinct DNS servers supported')
    ep=p['Endpoint']; host,port=ep.rsplit(':',1); host=host.strip('[]'); ip=ipaddress.ip_address(host)
    if forbidden(ipaddress.ip_network(ip)) or getattr(ip, 'scope_id', None) is not None or (ip.version==6 and not ep.startswith('[')) or not 1<=int(port)<=65535: raise ValueError('Invalid gateway endpoint')
    keep=int(p.get('PersistentKeepalive','25'))
    if not 0<=keep<=65535: raise ValueError('Invalid keepalive')
    conf=f'[Interface]\nPrivateKey = {a["PrivateKey"]}\n[Peer]\nPublicKey = {p["PublicKey"]}\nEndpoint = {ep}\nAllowedIPs = {", ".join(map(str,routes))}\nPersistentKeepalive = {keep}\n'
    return addresses,routes,dns,conf

def private_directory(p):
    info=p.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('Unsafe directory ownership or permissions: '+str(p))

def validate_topology(ns):
    links=json.loads(run('ip','-n',ns,'-j','-d','link','show',stdout=subprocess.PIPE).stdout)
    if {x['ifname'] for x in links}!={'lo','wg0'} or not any(x['ifname']=='wg0' and x.get('linkinfo',{}).get('info_kind')=='wireguard' for x in links):
        raise ValueError('Unsafe or incomplete namespace topology. Stop processes, remove and recreate the VPN.')
    for family in ('-4','-6'):
        routes=json.loads(run('ip','-n',ns,family,'-j','route','show','table','all',stdout=subprocess.PIPE).stdout)
        for r in routes:
            if r.get('dst')=='default' or r.get('dev') not in ('lo','wg0',None):
                raise ValueError('Unexpected namespace route. Refusing to launch the agent.')

def choose_profile(user):
    choices=sorted((Path(user.pw_dir)/'Downloads').glob('tunnelbun-agent-*.conf'))
    if not choices: raise ValueError('No downloaded agent profiles found. Pass the profile path explicitly.')
    for i,p in enumerate(choices,1): print(f'{i}: {p.name}')
    choice=input('Choose profile number: ').strip()
    if not choice.isdigit() or not 1<=int(choice)<=len(choices): raise ValueError('Invalid profile selection')
    return str(choices[int(choice)-1])

def read_profile_as_user(path, uid, user):
    # Read the file as the invoking user, not with root's filesystem permissions.
    p=Path(path)
    # A non-regular file or symlink is not a downloadable credential. Read as the invoking user.
    reader="import os,stat,sys; f=os.open(sys.argv[1],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW); st=os.fstat(f); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1, 'Profile must be an owned regular file without hard links'; os.fchmod(f,0o600); sys.stdout.buffer.write(os.fdopen(f,'rb').read(65537))"
    raw=run('setpriv','--reuid',str(uid),'--regid',str(user.pw_gid),'--init-groups','--no-new-privs','--','/usr/bin/python3','-I','-c',reader,str(p),stdout=subprocess.PIPE).stdout
    if len(raw)>65536: raise ValueError('Profile too large')
    return raw

def create_namespace(ns, root, raw, policy=None):
    addresses,routes,dns,conf=profile(raw.decode()); temp='mg'+secrets.token_hex(5)
    created=False; directory=False
    try:
        if not root.parent.exists():
            root.parent.mkdir(mode=0o755,parents=True); root.parent.chmod(0o755)
        private_directory(root.parent)
        root.mkdir(mode=0o755); directory=True; root.chmod(0o755)
        (root/'resolv.conf').write_text(''.join('nameserver '+str(x)+'\n' for x in dns) or 'nameserver 127.0.0.1\n')
        (root/'hosts').write_text('127.0.0.1 localhost\n::1 localhost\n')
        nss=Path('/etc/nsswitch.conf').read_text(); nss=re.sub(r'(?m)^hosts:.*$','hosts: files dns',nss); (root/'nsswitch.conf').write_text(nss)
        for public in ('resolv.conf','hosts','nsswitch.conf'): (root/public).chmod(0o644)
        run('ip','netns','add',ns); created=True
        run('ip','link','add',temp,'type','wireguard')
        run('ip','link','set',temp,'netns',ns)
        run('ip','-n',ns,'link','set',temp,'name','wg0')
        run('ip','netns','exec',ns,'wg','setconf','wg0','/dev/stdin',input=conf.encode())
        if policy is not None: install_policy(ns, policy, routes, dns)
        run('ip','-n',ns,'link','set','lo','up')
        for a in addresses: run('ip','-n',ns,'addr','add',str(a),'dev','wg0')
        run('ip','-n',ns,'link','set','wg0','up')
        for n in routes: run('ip','-n',ns,'route','replace',str(n),'dev','wg0')
        validate_topology(ns)
    except BaseException:
        subprocess.run(['ip','link','del',temp],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if created: subprocess.run(['ip','netns','del',ns])
        if directory: shutil.rmtree(root)
        raise

def main(argv):
    if argv and argv[0]=='check-runtime':
        if len(argv)<2 or len(argv[2:])%2:
            raise ValueError('Usage: tunnelbunctl agent-vpn check-runtime /absolute/runtime [--read-path /opt/assets]')
        original, resolved=trusted_runtime(argv[1])
        for flag, path in zip(argv[2::2], argv[3::2]):
            if flag!='--read-path': raise ValueError('Expected --read-path')
            trusted_read_path(path)
        print('Runtime path checks passed:', original, '->',resolved)
        print('This checks ownership and permissions, not dependencies or sandbox compatibility.')
        return
    if argv==['managed-list']:
        return managed_inventory()
    if argv==['gpu-list']:
        print(json.dumps(gpu_inventory(),indent=2)); return
    if argv==['capabilities']:
        return managed_capabilities()
    if argv and argv[0] in ('deploy','start','stop','logs','destroy','_restore','_down','_worker','_verify-quota','_verify-network','managed-status','zdr-status','_zdr-status','rotate-credential','restart'):
        return managed(argv)
    if len(argv)<2 or argv[0] not in ('create','run','status','remove') or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}',argv[1]):
        raise ValueError('Usage: sudo tunnelbunctl agent-vpn create NAME [PROFILE] | run NAME -- COMMAND | status NAME | remove NAME')
    if os.geteuid()!=0 or not os.environ.get('SUDO_UID','').isdigit() or int(os.environ['SUDO_UID'])==0:
        raise ValueError('Run using sudo from a normal Linux user account')
    uid=int(os.environ['SUDO_UID']); user=pwd.getpwuid(uid); ns='bunagent-'+argv[1]; action=argv[0]; args=argv[2:]
    os.environ['PATH']=PATH
    for cmd in ('ip','wg','setpriv'):
        if not shutil.which(cmd): raise ValueError('Missing host tool: '+cmd)
    root=Path('/etc/netns')/ns; meta=Path('/var/lib/tunnelbun-agent-vpn'); meta.mkdir(mode=0o700,exist_ok=True); private_directory(meta); owner=meta/ns; net=Path('/run/netns')/ns
    lock=open(meta/'.lock','a'); fcntl.flock(lock,fcntl.LOCK_EX)
    if action=='create':
        if not args: args=[choose_profile(user)]
        if len(args)!=1: raise ValueError('Choose a downloaded WireGuard profile')
        if net.exists(): raise ValueError('Agent namespace already exists; use status or run, or stop workloads before remove')
        if root.exists() or owner.exists(): raise ValueError('Stale agent VPN state (possibly after reboot). Use agent-vpn remove NAME, then create with the same saved profile; no new enrolment needed.')
        raw=read_profile_as_user(args[0],uid,user)
        create_namespace(ns, root, raw)
        try:
            owner.write_text(str(uid)); owner.chmod(0o644)
        except BaseException:
            run('ip','netns','del',ns); shutil.rmtree(root); raise
        _,_,dns,_=profile(raw.decode())
        print('Agent VPN ready:',argv[1], '— only WireGuard and loopback; no host fallback.')
        if not dns: print('No VPN DNS assigned. Enable network DNS for hostname resolution.')
        return
    if not owner.is_file() or owner.read_text()!=str(uid): raise ValueError('No agent namespace owned by this user')
    if action!='remove' and not net.exists(): raise ValueError('Namespace is absent (possibly after reboot). Remove stale local state and recreate from the saved profile.')
    if action=='status':
        if args: raise ValueError('Unexpected arguments')
        validate_topology(ns); run('ip','-n',ns,'-br','addr');run('ip','-n',ns,'route','show');run('ip','-n',ns,'-6','route','show');run('ip','netns','exec',ns,'wg','show','wg0','latest-handshakes');return
    if action=='remove':
        if args: raise ValueError('Unexpected arguments')
        if net.exists() and subprocess.check_output(['ip','netns','pids',ns]).strip(): raise ValueError('Stop all agent processes before removing their VPN')
        if net.exists(): run('ip','netns','del',ns)
        if root.exists(): shutil.rmtree(root)
        owner.unlink();print('Local namespace removed. Revoke the corresponding device in My devices.');return
    if len(args)<2 or args[0]!='--': raise ValueError('Supply -- followed by the agent command')
    private_directory(root.parent); private_directory(root)
    validate_topology(ns)
    if user.pw_gid == 0 or grp.getgrgid(user.pw_gid).gr_name in ('root','docker','sudo','wheel','lxd','incus','libvirt','disk','adm'):
        raise ValueError('Use a normal unprivileged primary group, not an administrative or host-device group')
    # No host network interface, no ambient capabilities, no privilege escalation.
    env={'PATH':PATH,'HOME':user.pw_dir,'USER':user.pw_name,'LOGNAME':user.pw_name,'LANG':'C.UTF-8','TERM':os.environ.get('TERM','dumb')}
    ip=shutil.which('ip'); sp=shutil.which('setpriv')
    # Preserve GPU device access without giving the process Docker/admin supplementary groups.
    gpu=[str(g.gr_gid) for g in grp.getgrall() if g.gr_name in ('video','render') and user.pw_name in g.gr_mem]
    groups=['--groups',','.join(gpu)] if gpu else ['--clear-groups']
    print('Interactive mode isolates networking only. Use managed deploy for filesystem, IPC and GPU confinement.',file=sys.stderr,flush=True)
    os.execve(ip,[ip,'netns','exec',ns,sp,'--reuid',str(uid),'--regid',str(user.pw_gid),*groups,'--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all','--no-new-privs','--','/usr/bin/env','PATH='+user.pw_dir+'/.local/bin:'+PATH,*args[1:]],env)

# Persistent workloads deliberately use a separate identity and a stricter policy.
# Only a trusted host administrator can deploy or alter them.
def parse_deployment(args, routes):
    if '--' not in args: raise ValueError('Supply -- /absolute/path/to/runtime [args]')
    i=args.index('--'); options=args[:i]; command=args[i+1:]
    if not command or not command[0].startswith('/') or len(command)>64 or sum(map(len,command))>8192 or any('\x00' in a or '\n' in a or '\r' in a for a in command):
        raise ValueError('Use an absolute executable path and at most 64 arguments (no secrets in arguments)')
    allowed=[]; ports=[]; resources={}; gpu=None; runtime=None; read_paths=[]; ipc=None; retention=None
    while options:
        if len(options)<2: raise ValueError('Expected --allow CIDR or --listen PORT')
        flag,value,*options=options
        if flag=='--allow':
            n=ipaddress.ip_network(value,strict=True)
            if forbidden(n) or not any(n.version==r.version and n.subnet_of(r) for r in routes): raise ValueError('Allowed network must be within the VPN profile routes')
            allowed.append(str(n))
        elif flag=='--listen':
            port=int(value)
            if not 1<=port<=65535: raise ValueError('Invalid TCP listener port')
            ports.append(port)
        elif flag=='--read-path':
            read_paths.append(validate_read_path(value))
            if len(read_paths)>16: raise ValueError('At most 16 read-only application paths')
        elif flag=='--runtime':
            if runtime is not None or value not in ('custom','pipkin','hermes','vllm','ollama','langgraph'):
                raise ValueError('Invalid or duplicate runtime profile label')
            runtime=value
        elif flag=='--retention':
            if retention is not None or value not in ('standard','zdr'): raise ValueError('Use --retention standard or zdr')
            retention=value
        elif flag=='--ipc':
            if ipc is not None or value not in ('strict','private'): raise ValueError('Use --ipc strict or --ipc private')
            ipc=value
        elif flag=='--gpu':
            if gpu is not None or not GPU_UUID.fullmatch(value):
                raise ValueError('Select exactly one physical GPU by NVIDIA UUID')
            gpu='GPU-'+value[4:].lower()
        elif flag in RESOURCE_BOUNDS:
            lo,hi=RESOURCE_BOUNDS[flag]
            if flag in resources or not re.fullmatch(r'[0-9]{1,7}',value) or not lo<=int(value)<=hi:
                raise ValueError('Invalid or duplicate resource limit: '+flag)
            resources[flag]=int(value)
        else: raise ValueError('Unknown deployment option: '+flag)
    if len(allowed)>32 or len(ports)>16 or (ports and not allowed): raise ValueError('Use at most 32 allowed networks and 16 ports; listeners require explicit peer networks')
    if retention=='zdr' and '--state-mib' in resources: raise ValueError('ZDR uses temporary memory, not persistent state quotas')
    resource_limits(resources)
    policy={'allow':sorted(set(allowed)), 'ports':sorted(set(ports)), 'command':command, 'gpu':gpu, 'resources':resources, 'runtime':runtime or 'custom', 'read_paths':sorted(set(read_paths)), 'ipc':ipc or 'strict','retention':retention or 'standard'}
    validate_zdr_runtime(policy)
    return policy

# A vLLM-labelled ZDR deployment is an offline, single-model inference server,
# not an arbitrary command with a cosmetic retention label. Validate on
# deployment and again at restore and execution.
ZDR_VLLM_FLAGS={'--disable-log-requests','--disable-log-stats','--disable-uvicorn-access-log','--no-enable-prefix-caching'}
def validate_zdr_runtime(policy):
    if policy.get('retention')!='zdr': return
    if policy.get('runtime')=='pipkin':
        raise ValueError('Use the AI quick-start native ZDR Pipkin client launcher; managed Pipkin requires the dedicated client endpoint contract')
    if policy.get('runtime')!='vllm': return
    cmd=policy['command']
    if len(cmd)<3 or Path(cmd[0]).name!='vllm' or cmd[1]!='serve' or cmd[2] not in policy.get('read_paths',[]):
        raise ValueError('ZDR vLLM requires vllm serve with an approved local model path')
    validate_read_path(cmd[2])
    if policy.get('ports')!=[8000] or len(policy.get('allow',[]))!=1 or ipaddress.ip_network(policy['allow'][0]).prefixlen!=32:
        raise ValueError('ZDR vLLM requires exactly one IPv4 client and TCP 8000')
    client=ipaddress.ip_network(policy['allow'][0]).network_address
    if not any(client in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError('ZDR vLLM requires a private IPv4 client')
    values={}; flags=set(); args=iter(cmd[3:])
    for arg in args:
        if arg in ZDR_VLLM_FLAGS:
            if arg in flags: raise ValueError('Duplicate ZDR vLLM flag')
            flags.add(arg)
        elif arg in ('--served-model-name','--host','--port','--max-model-len','--load-format'):
            if arg in values: raise ValueError('Duplicate ZDR vLLM option')
            values[arg]=next(args,'')
        else: raise ValueError('Unsupported ZDR vLLM option: '+arg)
    if flags!=ZDR_VLLM_FLAGS or values.get('--host')!='0.0.0.0' or values.get('--port')!='8000' or values.get('--load-format')!='safetensors' or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}',values.get('--served-model-name','')) or not re.fullmatch(r'[0-9]{1,6}',values.get('--max-model-len','')) or not 256<=int(values['--max-model-len'])<=262144:
        raise ValueError('ZDR vLLM requires explicit safe model, listener, context, no-log and no-prefix-cache options')



def validate_read_path(value):
    # Explicit application assets only; never allow the host root or broad data trees.
    p=Path(value)
    if not re.fullmatch(r'/opt/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*',value) or '..' in p.parts or '.' in p.parts or str(p)!=value:
        raise ValueError('Read-only application paths must be canonical paths below /opt')
    return value


def trusted_read_path(value):
    p=Path(validate_read_path(value))
    if p.resolve(strict=True)!=p or any(x.stat().st_uid!=0 or x.stat().st_mode&0o022 for x in (p,*p.parents)):
        raise ValueError('Application assets must be root-owned and not group/world writable: '+value)
    if not (p.is_dir() or p.is_file()): raise ValueError('Application asset must be a regular file or directory')
    return p


def trusted_runtime(value):
    original=Path(value)
    if not original.is_absolute() or str(original)!=value or '..' in original.parts:
        raise ValueError('Managed runtime must use a canonical absolute path')
    try:
        exe=original.resolve(strict=True)
    except FileNotFoundError:
        raise ValueError('Runtime does not exist: '+value+'. Install it or choose its actual absolute path. Run agent-vpn check-runtime first.') from None
    if any(p.is_relative_to('/home') or p.is_relative_to('/root') or p.is_relative_to('/run/user') for p in (original,exe)):
        raise ValueError('Managed workloads cannot use home-directory runtimes. Use interactive agent-vpn run, or install a separate trusted runtime under /opt.')
    if not exe.is_file() or not os.access(exe,os.X_OK) or any(
            p.stat().st_uid!=0 or p.stat().st_mode&0o022 for p in (original,*original.parents,exe,*exe.parents)):
        raise ValueError('Managed runtimes must be installed in a root-owned, non-writable location such as /opt or /usr/local/bin')
    return original,exe


def restrict_worker_filesystem(policy, home, credentials=None, scratch=()):
    """Enforce an inherited Landlock allowlist, in addition to systemd isolation.

    ABI 3 is required for truncate protection. No fallback on older kernels.
    """
    if platform.machine() not in ('x86_64','aarch64'):
        raise ValueError('Filesystem confinement requires Linux AMD64 or ARM64')
    libc=ctypes.CDLL(None,use_errno=True)
    libc.syscall.restype=ctypes.c_long
    def call(number,*args):
        result=libc.syscall(ctypes.c_long(number),*args)
        if result<0:
            error=ctypes.get_errno()
            raise OSError(error, 'Landlock confinement: '+os.strerror(error))
        return result
    abi=call(444,ctypes.c_void_p(),ctypes.c_size_t(0),ctypes.c_uint(1))
    ipc=policy.get('ipc','strict')
    if ipc not in ('strict','private'): raise ValueError('Invalid IPC policy')
    if abi<(9 if ipc=='private' else 3): raise ValueError('Required Landlock IPC/filesystem protections are unavailable')
    # Bits 0–14: execute, read/write, creation/removal, refer and truncate.
    execute=1; write=2; read=4; listdir=8
    readonly=read|listdir; runtime=readonly|execute
    writable=readonly|write|sum(1<<i for i in (4,5,7,8,10,12,13,14))
    # ABI 5 mediates device ioctls. ABI 6 scopes abstract sockets/signals;
    # ABI 9 also mediates pathname sockets to servers outside this domain.
    ioctl=(1<<15) if abi>=5 else 0
    resolve_unix=(1<<16) if abi>=9 else 0
    if ipc=='private': writable |= 1<<9  # socket creation in private writable trees only
    handled=((1<<15)-1)|ioctl|resolve_unix
    class Rule(ctypes.Structure):
        _pack_=1
        _fields_=[('access',ctypes.c_uint64),('parent',ctypes.c_int32)]
    attrs=(ctypes.c_uint64*3)(handled,0,3 if abi>=6 else 0)
    # Older kernels require the shorter compatible structure. Do not grant
    # RESOLVE_UNIX anywhere: same-domain servers remain reachable on ABI 9.
    size=24 if abi>=6 else 16 if abi>=4 else 8
    ruleset=call(444,ctypes.byref(attrs),ctypes.c_size_t(size),ctypes.c_uint(0))
    def allow(path,rights,required=False):
        try: fd=os.open(path,os.O_PATH|os.O_CLOEXEC)
        except FileNotFoundError:
            if required: raise
            return
        try:
            mode=os.fstat(fd).st_mode
            if not stat.S_ISDIR(mode):
                rights &= execute|read|write|(1<<14)|(ioctl if stat.S_ISCHR(mode) else 0)
            rule=Rule(rights,fd)
            call(445,ctypes.c_int(ruleset),ctypes.c_int(1),ctypes.byref(rule),ctypes.c_uint(0))
        finally: os.close(fd)
    try:
        for path in ('/usr/bin','/usr/sbin','/usr/lib','/usr/lib64','/usr/libexec','/usr/local/bin','/usr/local/lib','/usr/share','/bin','/sbin','/lib','/lib64'):
            allow(path,runtime)
        for path in ('/etc/resolv.conf','/etc/hosts','/etc/nsswitch.conf','/etc/ld.so.cache','/etc/passwd','/etc/group','/etc/localtime','/etc/ssl/certs','/etc/pki/tls/certs','/proc','/sys'):
            allow(path,readonly)
        original,exe=trusted_runtime(policy['command'][0])
        for binary in (original,exe):
            if binary.is_relative_to('/opt') and len(binary.parts)>2:
                # Include venv bundles even when their interpreter is a symlink to /usr.
                bundle=Path('/opt')/binary.parts[2]
                allow(trusted_read_path(str(bundle)),runtime,True)
        for path in policy.get('read_paths',[]): allow(trusted_read_path(path),readonly,True)
        for path in (home,*scratch,'/dev/shm'): allow(path,writable,True)
        for path in ('/dev/null','/dev/zero','/dev/full','/dev/random','/dev/urandom',*policy.get('gpu_nodes',{})):
            allow(path,read|write|ioctl)
        if credentials: allow(credentials,readonly,True)
        if libc.prctl(38,1,0,0,0)!=0: raise OSError(ctypes.get_errno(),'Cannot set no_new_privs')
        call(446,ctypes.c_int(ruleset),ctypes.c_uint(0))
    finally: os.close(ruleset)

def policy_rules(policy, routes, dns):
    # Validate the saved policy again before generating nft syntax.
    validate_zdr_runtime(policy)
    inference_only=policy.get('retention')=='zdr' and policy.get('runtime')=='vllm'
    p=parse_deployment([item for n in policy['allow'] for item in ('--allow',n)]+[item for port in policy['ports'] for item in ('--listen',str(port))]+['--',*policy['command']],routes)
    inbound=['iifname "lo" accept','iifname "wg0" ct state established,related accept']
    outbound=['oifname "lo" accept','oifname "wg0" ct state established,related accept']
    for d in ([] if inference_only else dns):
        family='ip' if d.version==4 else 'ip6'
        for protocol in ('udp','tcp'): outbound.append(f'oifname "wg0" {family} daddr {d} {protocol} dport 53 accept')
    for n in map(ipaddress.ip_network,p['allow']):
        family='ip' if n.version==4 else 'ip6'
        if not inference_only: outbound.append(f'oifname "wg0" {family} daddr {n} accept')
        for port in p['ports']: inbound.append(f'iifname "wg0" {family} saddr {n} tcp dport {port} accept')
    def chain(name, rules): return f'chain {name} {{ type filter hook {name} priority filter; policy drop;\n'+'\n'.join(r+';' for r in rules)+'\n}\n'
    return 'table inet tunnelbun_agent {\n'+chain('input',inbound)+chain('output',outbound)+chain('forward',[])+'}\n'


def install_policy(ns, policy, routes, dns):
    run('ip','netns','exec',ns,'nft','-f','-',input=policy_rules(policy,routes,dns).encode())


def credential_options(args):
    if '--' not in args: raise ValueError('Supply -- and a runtime command')
    i=args.index('--'); options=args[:i]; rest=args[i:]; kept=[]; credentials={}
    while options:
        if len(options)<2: raise ValueError('Incomplete deployment option')
        flag,value,*options=options
        if flag=='--credential':
            name,sep,path=value.partition('=')
            if not sep or not path or any(ch in path for ch in ('\n','\r','\x00')) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,47}',name) or name in credentials:
                raise ValueError('Use distinct --credential NAME=PRIVATE_FILE entries')
            credentials[name]=path
        else: kept.extend((flag,value))
    if len(credentials)>16: raise ValueError('At most 16 credentials supported')
    return kept+rest,credentials


def read_credential_as_user(path,uid,user):
    # Read as the caller; reject symlinks, devices, shared/hardlinked or public files.
    reader="import os,stat,sys; f=os.open(sys.argv[1],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW); st=os.fstat(f); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077, 'Credential must be an owned private regular file'; sys.stdout.buffer.write(os.fdopen(f,'rb').read(65537))"
    raw=run('setpriv','--reuid',str(uid),'--regid',str(user.pw_gid),'--init-groups','--no-new-privs','--','/usr/bin/python3','-I','-c',reader,str(path),stdout=subprocess.PIPE).stdout
    if not raw or len(raw)>65536: raise ValueError('Credential must contain 1–65536 bytes')
    return raw


def gpu_inventory():
    # Query the physical identity, not the CUDA ordinal. Reject active or pending MIG.
    raw=run('/usr/bin/nvidia-smi','--query-gpu=uuid,minor_number,memory.total,mig.mode.current,mig.mode.pending',
            '--format=csv,noheader,nounits',stdout=subprocess.PIPE).stdout.decode()
    result=[]
    for line in raw.splitlines():
        uuid,minor,memory,mig,pending=(v.strip() for v in line.split(','))
        if not GPU_UUID.fullmatch(uuid) or not minor.isdigit() or not memory.isdigit() or not 0<=int(minor)<=1048575 or not 0<int(memory)<=1048576:
            raise ValueError('Unsupported NVIDIA inventory')
        modes={'disabled','enabled','n/a','[n/a]','[not supported]','not supported'}
        if mig.lower() not in modes or pending.lower() not in modes:
            raise ValueError('Unknown NVIDIA MIG mode')
        result.append({'uuid':'GPU-'+uuid[4:].lower(),'minor':int(minor),'memory_mib':int(memory),
                       'assignable':mig.lower()!='enabled' and pending.lower()!='enabled'})
    if len({g['uuid'] for g in result})!=len(result) or len({g['minor'] for g in result})!=len(result):
        raise ValueError('Ambiguous NVIDIA inventory')
    return result


def physical_nodes(nodes):
    if not isinstance(nodes, dict): raise ValueError('Invalid GPU mapping')
    physical=[n for n in nodes if re.fullmatch(r'/dev/nvidia(?:0|[1-9][0-9]*)',n)]
    if not nodes: return []
    if len(physical)!=1 or set(nodes)!={physical[0],'/dev/nvidiactl','/dev/nvidia-uvm'}:
        raise ValueError('GPU mapping must contain exactly one physical device, control and UVM')
    for number in nodes.values():
        if not isinstance(number,list) or len(number)!=2 or any(type(x) is not int or x<0 for x in number):
            raise ValueError('Invalid GPU major/minor mapping')
    if len({tuple(v) for v in nodes.values()})!=3 or nodes[physical[0]][1]!=int(physical[0][11:]) or nodes['/dev/nvidiactl']!=[nodes[physical[0]][0],255]:
        raise ValueError('Unexpected NVIDIA device identity')
    return physical


def gpu_nodes(uuid):
    matches=[g for g in gpu_inventory() if g['uuid'].lower()==uuid.lower()]
    if len(matches)!=1 or not matches[0]['assignable']:
        raise ValueError('Selected physical NVIDIA GPU is unavailable or in MIG mode')
    nodes=['/dev/nvidia'+str(matches[0]['minor']),'/dev/nvidiactl','/dev/nvidia-uvm']
    result={}
    for node in nodes:
        st=Path(node).lstat()
        if not stat.S_ISCHR(st.st_mode) or st.st_uid!=0:
            raise ValueError('Unsafe NVIDIA character device: '+node)
        result[node]=[os.major(st.st_rdev),os.minor(st.st_rdev)]
    physical_nodes(result)
    return result


def gpu_groups(nodes):
    result=set()
    for node in nodes:
        st=Path(node).lstat()
        if not stat.S_ISCHR(st.st_mode) or st.st_uid!=0 or [os.major(st.st_rdev),os.minor(st.st_rdev)]!=nodes[node]:
            raise ValueError('NVIDIA device identity changed')
        if st.st_mode & 0o006 == 0o006: continue
        group=grp.getgrgid(st.st_gid).gr_name
        if group not in GPU_GROUPS or st.st_mode & 0o060 != 0o060:
            raise ValueError('GPU requires read/write access via a dedicated video, render or tunnelbun-gpu group: '+node)
        result.add(group)
    return sorted(result)


def validate_gpu_policy(policy):
    nodes=policy.get('gpu_nodes',{})
    physical=physical_nodes(nodes)
    uuid=policy.get('gpu')
    groups=policy.get('gpu_groups',[])
    if bool(uuid)!=bool(physical) or (uuid and not GPU_UUID.fullmatch(uuid)):
        raise ValueError('GPU selection and device mapping disagree')
    if not isinstance(groups,list) or len(groups)!=len(set(groups)) or any(g not in GPU_GROUPS for g in groups) or (groups and not uuid):
        raise ValueError('Invalid NVIDIA device groups')
    return physical


def reserve_gpu(base, state, policy):
    # Caller holds the existing host lock. A stopped workload retains its GPU
    # until destroy; a failed or interrupted deployment cannot free it silently.
    physical=validate_gpu_policy(policy)
    if not physical: return
    selected=tuple(policy['gpu_nodes'][physical[0]])
    for other in base.glob('bunagent-*'):
        if other==state: continue
        info=other.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_uid==0: continue  # interactive owner marker
        private_directory(other)
        saved=json.loads((other/'policy.json').read_text())
        prior=validate_gpu_policy(saved)
        if prior and (saved['gpu'].lower()==policy['gpu'].lower() or tuple(saved['gpu_nodes'][prior[0]])==selected):
            raise ValueError('GPU already reserved by a managed workload: '+other.name.removeprefix('bunagent-'))


def verify_gpu_visibility(nodes):
    physical_nodes(nodes)
    visible={str(p) for p in Path('/dev').glob('nvidia*')}
    if visible!=set(nodes): raise ValueError('Unexpected NVIDIA device visibility; refusing workload')


def verify_worker_gpu(nodes,check_visibility=True):
    # Visibility is checked before Landlock; actual device opens are checked after it.
    physical_nodes(nodes)
    if check_visibility: verify_gpu_visibility(nodes)
    for node,number in nodes.items():
        fd=os.open(node,os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd)
            if not stat.S_ISCHR(st.st_mode) or st.st_uid!=0 or [os.major(st.st_rdev),os.minor(st.st_rdev)]!=number:
                raise ValueError('NVIDIA device identity changed')
        finally: os.close(fd)


def verify_tmpfs(path,limit,mountinfo=None,stat_path=None):
    # Verify the actual mount, not merely a generated unit directive. The mount
    # must be the exact target and bounded, private tmpfs with no device/exec.
    mounts=[]
    for line in (Path('/proc/self/mountinfo').read_text() if mountinfo is None else mountinfo).splitlines():
        left,right=line.split(' - ',1); fields=left.split(); fs=right.split()
        if fields[4]==path: mounts.append((fields[5].split(','),fs[0]))
    if not mounts or mounts[-1][1]!='tmpfs' or not {'rw','nosuid','nodev','noexec'}.issubset(mounts[-1][0]):
        raise ValueError('Private bounded temporary filesystem unavailable: '+path)
    usage=os.statvfs(stat_path or path)
    if not 0<usage.f_blocks*usage.f_frsize<=limit*1024*1024 or not 0<usage.f_files<=SCRATCH_INODES:
        raise ValueError('Temporary filesystem size limit not enforced: '+path)


def verify_project_quota(path,limit):
    # Linux FS_IOC_FSGETXATTR / quotactl_fd(Q_GETQUOTA, PRJQUOTA).
    # Called as root before the worker starts, never by arbitrary runtime code.
    if platform.machine() not in ('x86_64','aarch64'):
        raise ValueError('Project quota verification requires Linux AMD64 or ARM64')
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        attrs=bytearray(28)
        fcntl.ioctl(fd,0x801c581f,attrs,True)
        flags,_,_,project,_=struct.unpack_from('=5I',attrs)
        if not project or not flags&0x200: raise ValueError('State directory lacks project quota inheritance')
        class Quota(ctypes.Structure):
            _fields_=[(k,ctypes.c_uint64) for k in ('bhard','bsoft','space','ihard','isoft','inodes','btime','itime')]+[('valid',ctypes.c_uint32)]
        quota=Quota(); libc=ctypes.CDLL(None,use_errno=True); libc.syscall.restype=ctypes.c_long
        if libc.syscall(ctypes.c_long(443),ctypes.c_int(fd),ctypes.c_uint(0x80000702),ctypes.c_uint(project),ctypes.byref(quota))<0:
            raise OSError(ctypes.get_errno(),'Unable to verify active project quota')
        if not quota.valid&1 or not 0<quota.bhard<=limit*1024:
            raise ValueError('Requested persistent state hard quota is not enforced')
        # Absolute systemd quotas cap blocks only. Add an inode hard limit to
        # prevent filling the host with empty files, then read it back.
        if not quota.valid&4 or not 0<quota.ihard<=65536:
            update=Quota(); update.ihard=65536; update.valid=4
            if libc.syscall(ctypes.c_long(443),ctypes.c_int(fd),ctypes.c_uint(0x80000802),ctypes.c_uint(project),ctypes.byref(update))<0:
                raise OSError(ctypes.get_errno(),'Unable to enforce project inode quota')
            quota=Quota()
            if libc.syscall(ctypes.c_long(443),ctypes.c_int(fd),ctypes.c_uint(0x80000702),ctypes.c_uint(project),ctypes.byref(quota))<0:
                raise OSError(ctypes.get_errno(),'Unable to verify project inode quota')
        if quota.valid&5!=5 or not 0<quota.bhard<=limit*1024 or not 0<quota.ihard<=65536:
            raise ValueError('Persistent state block/inode quota is not enforced')
    finally: os.close(fd)


def namespace_identity(path):
    info=os.stat(path)
    return [info.st_dev,info.st_ino]


def verify_namespaces(policy):
    expected=policy['namespaces']
    if namespace_identity('/proc/self/ns/net')!=expected['net']:
        raise ValueError('Worker is not in its assigned VPN network namespace')
    for kind in ('mnt','ipc'):
        if namespace_identity('/proc/self/ns/'+kind)==expected['host_'+kind]:
            raise ValueError('Private '+kind+' namespace is not active')


def verify_cgroup_limits(resources):
    paths=[line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::')]
    if len(paths)!=1 or not paths[0].startswith('/') or '..' in Path(paths[0]).parts:
        raise ValueError('Unable to identify cgroup v2 workload')
    group=Path('/sys/fs/cgroup')/paths[0].lstrip('/')
    cpu= (group/'cpu.max').read_text().split()
    if len(cpu)!=2 or not all(x.isdigit() for x in cpu) or not 0<int(cpu[0])*100<=resources['--cpu-percent']*int(cpu[1]):
        raise ValueError('Workload CPU quota is not enforced')
    for filename,limit in (('memory.max',resources['--memory-mib']*1024*1024),('pids.max',resources['--tasks-max'])):
        value=(group/filename).read_text().strip()
        if not value.isdigit() or not 0<int(value)<=limit: raise ValueError('Workload resource limit not enforced: '+filename)
    if (group/'memory.swap.max').read_text().strip()!='0': raise ValueError('Workload swap limit not enforced')


def verify_worker_sandbox(policy):
    resources=resource_limits(policy.get('resources',{}))
    verify_namespaces(policy)
    verify_cgroup_limits(resources)
    for path,limit in [(p,resources['--scratch-mib']) for p in SCRATCH_DIRS]+[('/dev/shm',resources['--shm-mib'])]:
        verify_tmpfs(path,limit)
    # No effective, permitted, inheritable or bounding capabilities; seccomp
    # must be active. Fail if the service was launched without its sandbox.
    status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if any(int(status.get(k,'1').strip(),16) for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')) or status.get('NoNewPrivs','').strip()!='1' or status.get('Seccomp','').strip()!='2':
        raise ValueError('Managed worker privilege/seccomp restrictions are not active')
    if policy.get('ipc','strict')=='strict':
        # socketpair is still permitted by systemd; standalone host socket access is not.
        try: probe=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        except PermissionError: pass
        except OSError as e:
            if e.errno not in (errno.EAFNOSUPPORT,errno.EPROTONOSUPPORT): raise
        else:
            probe.close(); raise ValueError('Strict UNIX socket restriction is not active')
    else:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM): pass


def restrict_quota_mutation():
    # Project inheritance/ID must not be mutable by a quota-limited worker.
    # Classic seccomp BPF, native little-endian AMD64/ARM64 only. Allow normal
    # GPU ioctls; deny file flag mutation and the newer file_setattr syscall.
    arch,ioctl_nr={'x86_64':(0xc000003e,16),'aarch64':(0xc00000b7,29)}[platform.machine()]
    class Instruction(ctypes.Structure):
        _fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
    denied=0x00050000|errno.EPERM; allowed=0x7fff0000
    instructions=[(0x20,0,0,4),(0x15,1,0,arch),(0x06,0,0,denied),
                  (0x20,0,0,0),(0x45,0,1,0x40000000),(0x06,0,0,denied),
                  (0x15,0,1,469),(0x06,0,0,denied),
                  (0x15,1,0,ioctl_nr),(0x06,0,0,allowed),(0x20,0,0,24),
                  (0x15,3,0,0x40086602),(0x15,2,0,0x40046602),
                  (0x15,1,0,0x401c5820),(0x06,0,0,allowed),(0x06,0,0,denied)]
    program=(Instruction*len(instructions))(*(Instruction(*i) for i in instructions))
    class Filter(ctypes.Structure):
        _fields_=[('length',ctypes.c_ushort),('filter',ctypes.POINTER(Instruction))]
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0)!=0 or libc.prctl(22,2,ctypes.byref(Filter(len(program),program)),0,0)!=0:
        raise OSError(ctypes.get_errno(),'Unable to enforce quota mutation restriction')


def worker_environment(policy,home,credentials=None):
    env={'PATH':PATH,'HOME':home,'LANG':'C.UTF-8','TMPDIR':SCRATCH_DIRS[0],
         'PYTHONDONTWRITEBYTECODE':'1','CUDA_VISIBLE_DEVICES':''}
    if policy.get('retention')=='zdr':
        env.update(VLLM_DO_NOT_TRACK='1',VLLM_CONFIGURE_LOGGING='0',DO_NOT_TRACK='1',HF_HUB_DISABLE_TELEMETRY='1',HF_HUB_OFFLINE='1',VLLM_NO_USAGE_STATS='1',VLLM_LOGGING_LEVEL='ERROR',HF_HOME=home+'/.cache/huggingface',XDG_CACHE_HOME=home+'/.cache',XDG_CONFIG_HOME=home+'/.config',XDG_DATA_HOME=home+'/.local/share')
    if credentials: env['CREDENTIALS_DIRECTORY']=credentials
    if policy.get('gpu'): env.update(CUDA_VISIBLE_DEVICES=policy['gpu'],CUDA_DEVICE_ORDER='PCI_BUS_ID')
    if policy.get('runtime')=='vllm':
        env.update(VLLM_RPC_BASE_PATH=SCRATCH_DIRS[0],VLLM_NO_USAGE_STATS='1',HF_HUB_OFFLINE='1')
        # Older kernels can still run compatible single-engine vLLM releases;
        # never relax the strict socket policy to accommodate the application.
        if policy.get('ipc','strict')=='strict': env['VLLM_ENABLE_V1_MULTIPROCESSING']='0'
    return env


def managed_capabilities():
    report={}
    for key,fn in (('landlock_abi',landlock_abi),('systemd_version',systemd_version)):
        try: report[key]=fn()
        except (OSError,ValueError,subprocess.SubprocessError): report[key]=None
    report['strict_ipc_supported']=(report['landlock_abi'] or 0)>=3
    report['private_ipc_supported']=(report['landlock_abi'] or 0)>=9
    report['project_quota_directive_supported']=(report['systemd_version'] or 0)>=258
    try: report['cgroup_v2_controllers']=Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()
    except OSError: report['cgroup_v2_controllers']=[]
    try: report['gpus']=gpu_inventory()
    except (OSError,ValueError,subprocess.SubprocessError): report['gpus']=None
    print(json.dumps(report,indent=2))


def managed_units(name, credentials=(), policy=None):
    import hashlib
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}',name): raise ValueError('Invalid workload name')
    ns='bunagent-'+name; net='tunnelbun-agent-net-'+name+'.service'; work='tunnelbun-agent-work-'+name+'.service'
    account='mg-'+hashlib.sha256(name.encode()).hexdigest()[:20]
    state='tunnelbun-work-'+name
    n=f'''[Unit]
Description=Tunnelbun isolated VPN ({name})
After=network-online.target
Wants=network-online.target
StopWhenUnneeded=yes
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/tunnelbunctl agent-vpn _restore {name}
ExecStop=/usr/local/bin/tunnelbunctl agent-vpn _down {name}
TimeoutStartSec=180
TimeoutStopSec=45
UMask=0077
'''
    if len(credentials)>16 or any(not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,47}',c) for c in credentials): raise ValueError('Invalid credential name')
    loads=''.join(f'LoadCredential={c}:/var/lib/tunnelbun-agent-vpn/{ns}/credentials/{c}\n' for c in sorted(credentials))
    policy=policy or {}; resources=resource_limits(policy.get('resources',{})); nodes=policy.get('gpu_nodes',{})
    validate_gpu_policy(policy)
    ipc=policy.get('ipc','strict')
    if ipc not in ('strict','private'): raise ValueError('Invalid IPC policy')
    groups=policy.get('gpu_groups',[])
    supplemental='SupplementaryGroups='+ ' '.join(groups)+'\n' if groups else ''
    quota=(f"StateDirectoryQuota={resources['--state-mib']}M\nStateDirectoryAccounting=yes\nExecStartPre=+/usr/local/bin/tunnelbunctl agent-vpn _verify-quota {name}\n" if '--state-mib' in resources else '')
    families='AF_INET AF_INET6 AF_NETLINK'+(' AF_UNIX' if ipc=='private' else '')
    scratch=resources['--scratch-mib']; shm=resources['--shm-mib']
    devices='DevicePolicy=closed\n'+''.join(f'DeviceAllow={node} rw\nBindPaths={node}\n' for node in sorted(nodes))
    cpu=f"CPUQuota={resources['--cpu-percent']}%\n"
    memory=resources.get('--memory-mib',4096); tasks=resources.get('--tasks-max',512)
    retention=policy.get('retention','standard')
    if retention not in ('standard','zdr'): raise ValueError('Invalid retention policy')
    validate_zdr_runtime(policy)
    if retention=='zdr' and '--state-mib' in resources: raise ValueError('ZDR cannot use persistent state quotas')
    home_config=(f'StateDirectory={state}\nStateDirectoryMode=0700\n{quota}WorkingDirectory=/var/lib/{state}\nEnvironment=HOME=/var/lib/{state}\n' if retention=='standard' else f'WorkingDirectory={SCRATCH_DIRS[0]}\nEnvironment=HOME={SCRATCH_DIRS[0]}\n')
    output='journal' if retention=='standard' else 'null'
    w=f'''[Unit]
Description=Tunnelbun isolated agent ({name})
Requires={net}
BindsTo={net}
After={net}
StartLimitIntervalSec=120s
StartLimitBurst=5
[Service]
Type=simple
DynamicUser=yes
User={account}
{supplemental}{home_config}{loads}NetworkNamespacePath=/run/netns/{ns}
ExecStartPre=+/usr/local/bin/tunnelbunctl agent-vpn _verify-network {name}
ExecStart=/usr/local/bin/tunnelbunctl agent-vpn _worker {name}
Restart=on-failure
RestartSec=10s
TimeoutStopSec=30s
KillMode=control-group
OOMPolicy=stop
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateMounts=yes
StandardInput=null
StandardOutput={output}
StandardError={output}
SystemCallArchitectures=native
PrivateTmp=yes
PrivateDevices=yes
{devices}PrivateIPC=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
ProtectClock=yes
ProtectHostname=yes
LimitCORE=0
RestrictAddressFamilies={families}
SystemCallFilter=~@mount @reboot @swap @obsolete @raw-io @debug
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register
SystemCallErrorNumber=EPERM
TemporaryFileSystem=/run:ro
TemporaryFileSystem={SCRATCH_DIRS[0]}:rw,nosuid,nodev,noexec,size={scratch}M,mode=1777,nr_inodes={SCRATCH_INODES}
TemporaryFileSystem={SCRATCH_DIRS[1]}:rw,nosuid,nodev,noexec,size={scratch}M,mode=1777,nr_inodes={SCRATCH_INODES}
TemporaryFileSystem=/dev/shm:rw,nosuid,nodev,noexec,size={shm}M,mode=1777,nr_inodes={SCRATCH_INODES}
BindReadOnlyPaths=/etc/netns/{ns}/resolv.conf:/etc/resolv.conf /etc/netns/{ns}/hosts:/etc/hosts /etc/netns/{ns}/nsswitch.conf:/etc/nsswitch.conf
InaccessiblePaths=-/var/lib/tunnelbun -/var/lib/tunnelbun-agent -/var/lib/tunnelbun-agent-vpn -/etc/tunnelbun
InaccessiblePaths=-/var/log -/var/spool -/var/cache -/etc/ssh -/etc/ssl/private -/etc/wireguard -/etc/NetworkManager/system-connections -/mnt -/media -/srv
InaccessiblePaths=-/etc/tunnelbun -/var/lib/tunnelbun -/var/lib/docker -/var/lib/containerd -/var/lib/kubelet
{cpu}TasksMax={tasks}
MemoryAccounting=yes
MemoryMax={memory}M
MemorySwapMax=0
LogRateLimitIntervalSec=30s
LogRateLimitBurst=1000
InaccessiblePaths=-/proc/kcore -/proc/keys -/proc/kallsyms -/sys/kernel/debug -/sys/kernel/tracing -/sys/firmware
[Install]
WantedBy=multi-user.target
'''
    return net,work,n,w


def private_write(path, data, mode=0o600):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode),'wb') as f:
        os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())


def managed_inventory():
    uid=os.environ.get('SUDO_UID','')
    if os.geteuid()!=0 or not uid.isdigit() or int(uid)==0:
        raise ValueError('Use sudo from a normal Linux administrator account')
    os.environ['PATH']=PATH
    base=Path('/var/lib/tunnelbun-agent-vpn')
    if not base.exists(): print('[]'); return
    private_directory(base)
    result=[]
    with open(base/'.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_SH)
        for state in sorted(base.glob('bunagent-*')):
            name=state.name.removeprefix('bunagent-')
            if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}',name) or not state.is_dir(): continue
            private_directory(state)
            if (state/'owner').read_text()!=uid: continue
            policy=json.loads((state/'policy.json').read_text())
            _,unit,_,_=managed_units(name)
            status=subprocess.run(['systemctl','show',unit,'--property=ActiveState,SubState,UnitFileState,LoadState','--no-pager'],capture_output=True,text=True,timeout=15)
            fields=dict(line.split('=',1) for line in status.stdout.splitlines() if '=' in line) if status.returncode==0 else {}
            result.append({'name':name,'gpu':policy.get('gpu'),'resources':resource_limits(policy.get('resources',{})),
                           'ipc':policy.get('ipc','strict'), 'retention':policy.get('retention','standard'), 'retiring':(state/'retiring').exists(),
                           'active_state':fields.get('ActiveState','unknown'), 'sub_state':fields.get('SubState','unknown'),
                           'load_state':fields.get('LoadState','unknown'),'startup':fields.get('UnitFileState','unknown')})
    print(json.dumps(result,indent=2))


def verify_zdr_host_controls(name, policy):
    """Read-only running-service checks. Never read request data or output."""
    if policy.get('retention')!='zdr': raise ValueError('No ZDR policy')
    validate_zdr_runtime(policy)
    unit='tunnelbun-agent-work-'+name+'.service'
    props='ActiveState,MainPID,ControlGroup,MemorySwapMax,LimitCORE,StandardOutput,StandardError,StateDirectory,ProtectSystem,DynamicUser,NoNewPrivileges'
    fields=dict(line.split('=',1) for line in run('systemctl','show',unit,'--property='+props,'--all','--no-pager',stdout=subprocess.PIPE).stdout.decode().splitlines() if '=' in line)
    expected={'ActiveState':'active','MemorySwapMax':'0','LimitCORE':'0','StandardOutput':'null','StandardError':'null','StateDirectory':'','ProtectSystem':'strict','DynamicUser':'yes','NoNewPrivileges':'yes'}
    if any(fields.get(k)!=v for k,v in expected.items()): raise ValueError('Running unit does not enforce ZDR settings')
    pid=int(fields.get('MainPID','0'))
    if pid<=1: raise ValueError('No live worker')
    proc=Path('/proc')/str(pid)
    cg=fields.get('ControlGroup','')
    if not cg.startswith('/') or '..' in Path(cg).parts or cg=='/': raise ValueError('Invalid workload cgroup')
    if '0::'+cg not in (proc/'cgroup').read_text().splitlines(): raise ValueError('Worker cgroup mismatch')
    group=Path('/sys/fs/cgroup')/cg.lstrip('/')
    if any((group/f).read_text().strip()!='0' for f in ('memory.swap.max','memory.swap.current')): raise ValueError('Swap is not disabled for running workload')
    if any(os.readlink(proc/'fd'/str(fd))!='/dev/null' for fd in (1,2)): raise ValueError('Worker output is not connected to null')
    status=dict(line.split(':',1) for line in (proc/'status').read_text().splitlines() if ':' in line)
    if status.get('NoNewPrivs','').strip()!='1' or status.get('Seccomp','').strip()!='2': raise ValueError('Worker sandbox not active')
    if namespace_identity(proc/'ns'/'net')!=namespace_identity('/run/netns/bunagent-'+name): raise ValueError('Worker network namespace mismatch')
    mounts=(proc/'mountinfo').read_text()
    resources=resource_limits(policy.get('resources',{}))
    for path,limit in [(p,resources['--scratch-mib']) for p in SCRATCH_DIRS]+[('/dev/shm',resources['--shm-mib'])]:
        verify_tmpfs(path,limit,mountinfo=mounts,stat_path=proc/'root'/path.lstrip('/'))
    # For strict inference verify the installed nft policy has default-deny
    # output and exactly the two expected response/loopback rules.
    if policy.get('runtime')=='vllm':
        raw=run('ip','netns','exec','bunagent-'+name,'nft','-j','list','table','inet','tunnelbun_agent',stdout=subprocess.PIPE).stdout
        verify_zdr_inference_firewall(json.loads(raw),policy)
    # Recheck PID to avoid returning evidence across a restart.
    if run('systemctl','show',unit,'--property=MainPID','--value',stdout=subprocess.PIPE).stdout.decode().strip()!=str(pid):
        raise ValueError('Worker changed during checks')
    return {'status':'verified','scope':'host-controls','remote_retention_verified':False}

def verify_zdr_inference_firewall(data,policy):
    items=data['nftables']
    chain={c['name']:c for item in items if (c:=item.get('chain'))}
    for name in ('input','output','forward'):
        c=chain.get(name,{})
        if c.get('hook')!=name or c.get('policy')!='drop' or c.get('type')!='filter': raise ValueError('ZDR firewall default deny missing')
    if len(chain)!=3: raise ValueError('Unexpected inference firewall chain')
    rules={name:[] for name in chain}
    for item in items:
        if 'rule' in item:
            r=item['rule']; rules[r['chain']].append(r['expr'])
    def match(left,right): return {'match':{'op':'==','left':left,'right':right}}
    def meta(k,v): return match({'meta':{'key':k}},v)
    def payload(proto,key,v): return match({'payload':{'protocol':proto,'field':key}},v)
    def established(expr,key):
        if len(expr)!=3 or expr[0]!=meta(key,'wg0') or expr[2]!={'accept':None}: return False
        m=expr[1].get('match',{})
        right=m.get('right',[])
        if isinstance(right,dict): right=right.get('set',[])
        return m.get('left')=={'ct':{'key':'state'}} and m.get('op') in ('in','==') and isinstance(right,list) and set(right)=={'established','related'}
    def base_rules(rs,key):
        return len(rs)>=2 and rs[0]==[meta(key,'lo'),{'accept':None}] and established(rs[1],key)
    if len(rules['output'])!=2 or not base_rules(rules['output'],'oifname') or rules['forward']:
        raise ValueError('ZDR inference has unexpected outbound access')
    rs=rules['input']
    ip=str(ipaddress.ip_network(policy['allow'][0]).network_address)
    if len(rs)!=3 or not base_rules(rs,'iifname'):
        raise ValueError('Unexpected ZDR inference ingress')
    expected=[meta('iifname','wg0'),payload('ip','saddr',ip),payload('tcp','dport',8000),{'accept':None}]
    expected_prefix=[meta('iifname','wg0'),payload('ip','saddr',{'prefix':{'addr':ip,'len':32}}),payload('tcp','dport',8000),{'accept':None}]
    if rs[2] not in (expected,expected_prefix): raise ValueError('ZDR inference ingress does not match selected client')

def managed(argv):
    if len(argv)<2 or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}',argv[1]): raise ValueError('Usage: agent-vpn deploy NAME PROFILE [--allow CIDR] [--listen PORT] -- /absolute/runtime [args] | start|stop|restart|logs|managed-status|destroy NAME | rotate-credential NAME CREDENTIAL PRIVATE_FILE')
    action,name,*args=argv; ns='bunagent-'+name; root=Path('/etc/netns')/ns
    base=Path('/var/lib/tunnelbun-agent-vpn'); state=base/ns; net=Path('/run/netns')/ns
    netunit,workunit,ntext,wtext=managed_units(name); unitdir=Path('/etc/systemd/system'); units=[unitdir/netunit,unitdir/workunit]
    os.environ['PATH']=PATH
    if action=='_worker':
        if args or not 61184<=os.getuid()<=65519: raise ValueError('Managed worker requires a dedicated systemd dynamic user')
        # systemd joins the namespace before exec; failure to join prevents execution.
        private_directory(root)
        policy=json.loads((root/'command.json').read_text()); cmd=policy['command']
        validate_zdr_runtime(policy)
        retention=policy.get('retention','standard')
        if retention not in ('standard','zdr'): raise ValueError('Invalid retention policy')
        home='/var/lib/tunnelbun-work-'+name if retention=='standard' else SCRATCH_DIRS[0]
        if os.environ.get('HOME')!=home: raise ValueError('Managed worker has an unexpected state directory')
        if retention=='zdr':
            # Verify the private tmpfs mount before creating a memory-backed home.
            verify_worker_sandbox(policy)
            import tempfile
            home=tempfile.mkdtemp(prefix='home-',dir=home)
            os.chdir(home)
        st=os.stat(home)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
            raise ValueError('Managed worker state directory is not private')
        env=worker_environment(policy,home,os.environ.get('CREDENTIALS_DIRECTORY'))
        validate_gpu_policy(policy)
        verify_worker_sandbox(policy)
        verify_gpu_visibility(policy.get('gpu_nodes',{}))
        # Never hand inherited host file descriptors to the workload. Keep only
        # systemd's intentionally connected standard streams.
        for fd in os.listdir('/proc/self/fd'):
            if fd.isdigit() and int(fd)>2:
                try: os.close(int(fd))
                except OSError: pass
        if '--state-mib' in policy.get('resources',{}): restrict_quota_mutation()
        restrict_worker_filesystem(policy,env['HOME'],env.get('CREDENTIALS_DIRECTORY'),scratch=SCRATCH_DIRS)
        verify_worker_gpu(policy.get('gpu_nodes',{}),check_visibility=False)
        os.execve(cmd[0],cmd,env)
    if os.geteuid()!=0: raise ValueError('Run this operation with sudo on the agent host')
    if action in ('zdr-status','_zdr-status'):
        if args: raise ValueError('Unexpected arguments')
        private_directory(state)
        if action=='zdr-status' and (state/'owner').read_text()!=os.environ.get('SUDO_UID',''): raise ValueError('Workload belongs to another host operator')
        if (state/'retiring').exists(): raise ValueError('Workload is retiring')
        policy=json.loads((state/'policy.json').read_text())
        print(json.dumps(verify_zdr_host_controls(name,policy)))
        return
    base.mkdir(mode=0o700,exist_ok=True); private_directory(base)
    def down():
        if net.exists():
            if run('ip','netns','pids',ns,stdout=subprocess.PIPE).stdout.strip(): raise ValueError('Namespace still has running processes; stop the workload first')
            run('ip','netns','del',ns)
        if root.exists(): private_directory(root); shutil.rmtree(root)
    if action=='_verify-network':
        if args: raise ValueError('Unexpected arguments')
        private_directory(state)
        if (state/'retiring').exists(): raise ValueError('Workload is being retired')
        validate_topology(ns)
        # Reapply atomically on every worker restart, including after a failed
        # execution. A missing nftables table must never permit worker startup.
        saved=json.loads((state/'policy.json').read_text())
        _,routes,dns,_=profile((state/'profile.conf').read_text())
        rules=policy_rules(saved,routes,dns)
        run('ip','netns','exec',ns,'nft','-f','-',input=('add table inet tunnelbun_agent\ndelete table inet tunnelbun_agent\n'+rules).encode())
        return
    if action=='_verify-quota':
        if args: raise ValueError('Unexpected arguments')
        private_directory(state)
        if (state/'retiring').exists(): raise ValueError('Workload is being retired')
        saved=json.loads((state/'policy.json').read_text())
        limit=resource_limits(saved.get('resources',{})).get('--state-mib')
        if limit is None: raise ValueError('No persistent state quota configured')
        verify_project_quota(Path('/var/lib/private')/('tunnelbun-work-'+name),limit)
        return
    if action in ('_restore','_down'):
        if args: raise ValueError('Unexpected arguments')
        private_directory(state)
        with open(base/'.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            down()
            if action=='_restore':
                raw=(state/'profile.conf').read_bytes(); policy=json.loads((state/'policy.json').read_text())
                if (state/'retiring').exists(): raise ValueError('Workload is being retired')
                validate_zdr_runtime(policy)
                require_host_support(policy)
                trusted_runtime(policy['command'][0])
                for asset in policy.get('read_paths',[]): trusted_read_path(asset)
                reserve_gpu(base,state,policy)
                if policy.get('gpu') and (gpu_nodes(policy['gpu'])!=policy.get('gpu_nodes') or gpu_groups(policy['gpu_nodes'])!=policy.get('gpu_groups',[])):
                    raise ValueError('GPU mapping or access groups changed; redeploy with the selected GPU')
                create_namespace(ns,root,raw,policy)
                try:
                    worker_policy={k:policy[k] for k in ('command','gpu','gpu_nodes','gpu_groups','read_paths','resources','ipc','runtime','retention','allow','ports') if k in policy}
                    worker_policy['namespaces']={'net':namespace_identity(net),'host_mnt':namespace_identity('/proc/self/ns/mnt'),'host_ipc':namespace_identity('/proc/self/ns/ipc')}
                    private_write(root/'command.json',json.dumps(worker_policy).encode(),0o644)
                except BaseException: down(); raise
        return
    with open(base/'.operations.lock','a') as operations:
        fcntl.flock(operations,fcntl.LOCK_EX)
        sudo_uid=os.environ.get('SUDO_UID','')
        if not sudo_uid.isdigit() or int(sudo_uid)==0: raise ValueError('Use sudo from a normal Linux administrator account')
        uid=int(sudo_uid)
        if action=='deploy':
            if not args: raise ValueError('Supply a downloaded profile path')
            for tool in ('ip','wg','nft','setpriv','systemctl'):
                if not shutil.which(tool): raise ValueError('Missing host tool: '+tool)
            user=pwd.getpwuid(uid); selected=choose_profile(user) if args[0]=='auto' else args[0]
            raw=read_profile_as_user(selected,uid,user); _,routes,dns,_=profile(raw.decode()); flags,files=credential_options(args[1:]); policy=parse_deployment(flags,routes)
            policy['resources']=resource_limits(policy['resources'])
            require_host_support(policy)
            for asset in policy['read_paths']: trusted_read_path(asset)
            if policy.get('retention')=='zdr' and policy.get('runtime')=='vllm' and files: raise ValueError('ZDR vLLM does not accept persistent credentials')
            credential_data={n:read_credential_as_user(p,uid,user) for n,p in files.items()}
            if policy['gpu']:
                policy['gpu_nodes']=gpu_nodes(policy['gpu'])
                policy['gpu_groups']=gpu_groups(policy['gpu_nodes'])
            netunit,workunit,ntext,wtext=managed_units(name,credential_data,policy)
            trusted_runtime(policy['command'][0])
            with open(base/'.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                if any(p.exists() or p.is_symlink() for p in (state,root,net,*units)): raise ValueError('Name already in use; choose a new name or destroy the old workload')
                # A retired service may retain sensitive application state. Never
                # assign that state to a new operator or deployment by name reuse.
                retained=(Path('/var/lib')/('tunnelbun-work-'+name),Path('/var/lib/private')/('tunnelbun-work-'+name))
                if any(p.exists() or p.is_symlink() for p in retained): raise ValueError('Retired application data exists for this name. Choose a new name or have an administrator archive and remove the retained data first.')
                reserve_gpu(base,state,policy)
                state.mkdir(mode=0o700); written=[]
                try:
                    private_write(state/'profile.conf',raw)
                    private_write(state/'policy.json',json.dumps(policy).encode())
                    private_write(state/'owner',str(uid).encode())
                    private_write(state/'generation',secrets.token_hex(16).encode())
                    if credential_data:
                        (state/'credentials').mkdir(mode=0o700)
                        for n,data in credential_data.items(): private_write(state/'credentials'/n,data)
                    for path,text in zip(units,(ntext,wtext)):
                        private_write(path,text.encode(),0o644); written.append(path)
                except BaseException:
                    for path in written: path.unlink()
                    shutil.rmtree(state); raise
            run('systemctl','daemon-reload')
            print('Workload configured. Check managed-status; application logs are suppressed in ZDR mode.',flush=True)
            run('systemctl','enable','--now',workunit,timeout=240)
            print('Service enabled. Verify actual connectivity with managed-status; no unrestricted egress.')
            return
        private_directory(state)
        if (state/'owner').read_text()!=str(uid): raise ValueError('Workload belongs to another host operator')
        if (state/'retiring').exists() and action not in ('destroy','logs','managed-status'):
            raise ValueError('Workload is being retired; finish destroy before redeploying')
        if action=='rotate-credential':
            if len(args)!=2 or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,47}',args[0]): raise ValueError('Usage: rotate-credential NAME CREDENTIAL PRIVATE_FILE')
            n,path=args; raw=read_credential_as_user(path,uid,pwd.getpwuid(uid))
            with open(base/'.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                directory=state/'credentials'; private_directory(directory); target=directory/n
                st=target.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077: raise ValueError('Credential not found or unsafe')
                temp=directory/('.rotate-'+secrets.token_hex(12))
                try:
                    private_write(temp,raw); os.replace(temp,target)
                    fd=os.open(directory,os.O_DIRECTORY)
                    try: os.fsync(fd)
                    finally: os.close(fd)
                finally: temp.unlink(missing_ok=True)
            print('Credential replaced. Restart the workload explicitly to load the new value; revoke the old upstream credential separately.')
            return
        if args: raise ValueError('Unexpected arguments')
        if action=='start': run('systemctl','enable','--now',workunit,timeout=240)
        elif action=='stop': run('systemctl','disable','--now',workunit,timeout=60)
        elif action=='restart': run('systemctl','restart',workunit,timeout=240)
        elif action=='logs':
            if json.loads((state/'policy.json').read_text()).get('retention')=='zdr':
                print('ZDR application logs are disabled. Use managed-status and zdr-status.')
            else: run('journalctl','-u',netunit,'-u',workunit,'-n','80','--no-pager')
        elif action=='managed-status':
            subprocess.run(['systemctl','status',netunit,workunit,'--no-pager'],timeout=15)
            if net.exists():
                validate_topology(ns); run('ip','netns','exec',ns,'wg','show','wg0','latest-handshakes'); run('ip','netns','exec',ns,'nft','list','table','inet','tunnelbun_agent')
        elif action=='destroy':
            # Prevent execution-host polling or a queued restore from resurrecting
            # the unit while it is being disabled. Retain marker on failed cleanup.
            with open(base/'.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                if not (state/'retiring').exists(): private_write(state/'retiring',b'1')
            run('systemctl','disable','--now',workunit,timeout=60); run('systemctl','stop',netunit,timeout=60)
            with open(base/'.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX); down()
                for path in units: path.unlink(missing_ok=True)
                shutil.rmtree(state)
            run('systemctl','daemon-reload')
            print('Workload removed. Standard-mode StateDirectory data, if any, is retained; ZDR temporary homes are released when the unit stops. Revoke its VPN device in My devices.')
        else: raise ValueError('Unknown managed operation')


if __name__=='__main__':
    try: main(sys.argv[1:])
    except (ValueError,KeyError,OSError,EOFError,configparser.Error,subprocess.CalledProcessError,subprocess.TimeoutExpired) as e:
        # Never print the config or raw private keys on parsing errors.
        if isinstance(e,configparser.Error): print('Invalid WireGuard profile syntax',file=sys.stderr)
        else: print('Agent VPN:',e,file=sys.stderr)
        sys.exit(1)
