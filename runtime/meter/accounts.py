"""Per-port credentials. Existing credentials remain in the original secrets owner."""
import copy
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import unicodedata
import urllib.parse
import uuid

if Path('/app/runtime/configuration.py').is_file():
    sys.path.insert(0, '/app/runtime')
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from configuration import MODES, client_links, load_private, render

PORTS = {port: name for _,port,name in MODES}
SECTIONS = {443:'reality',7000:'hysteria2',7001:'hysteria2_salamander',7002:'tuic',7003:'trojan'}
CORE = {p:'xray' if p==443 else 'sing-box' for p in PORTS}
ADDRESS = {'xray':'127.0.0.1:18443','sing-box':'127.0.0.1:18700'}
TZ = 'America/Los_Angeles'


def save(path, obj):
    if path.is_symlink():
        raise ValueError('symlink refused')
    file = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w', encoding='utf8') as f:
            file = Path(f.name)
            json.dump(obj, f, ensure_ascii=False, separators=(',',':'))
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        file.replace(path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if file is not None:
            file.unlink(missing_ok=True)


def read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError('private file required')
    return json.loads(path.read_text())


def valid_name(name):
    if not isinstance(name,str) or not (1<=len(name)<=48) or name.strip()!=name or name=='默认':
        raise ValueError('invalid or reserved display name')
    if any(unicodedata.category(c).startswith('C') for c in name):
        raise ValueError('invalid display name')
    return unicodedata.normalize('NFC',name)


def add(registry, port, name):
    name=valid_name(name)
    if port not in PORTS:
        raise ValueError('unsupported port')
    for a in registry['accounts']:
        if a['name']==name and a['port']==port:
            return a,False
    row={'id':str(port)+'-'+secrets.token_hex(6), 'port':port,'name':name}
    if port in (443,7002):
        row['uuid']=str(uuid.uuid4())
    if port!=443:
        row['password']=secrets.token_urlsafe(24)
    registry['accounts'].append(row)
    return row,True


def rows(private, registry):
    # Older managers reject schema 2 instead of silently restoring retired logins.
    if type(registry['schema']) is not int or registry['schema'] not in (1, 2) or not isinstance(registry['accounts'],list):
        raise ValueError('unrecognized registry')
    reality=private['reality']
    if len(reality['clients'])!=1 or reality['clients'][0]['id']!=reality['uuid']:
        raise ValueError('unexpected original identities')
    users=[]
    if registry['schema']==1:
        for port,section in SECTIONS.items():
            base={'port':port,'name':'默认','id':str(port)+'-default'}
            base.update({k:v for k,v in private[section].items() if k in ('uuid','password')})
            users.append(base)
    seen=set()
    for user in registry['accounts']:
        port=user['port']
        if port not in PORTS or not re.fullmatch(str(port)+r'-[a-f0-9]{12}',user['id']):
            raise ValueError('unknown identity')
        if valid_name(user['name'])!=user['name']:
            raise ValueError('inconsistent display name')
        if port in (443,7002) and str(uuid.UUID(user['uuid']))!=user['uuid']:
            raise ValueError('invalid user UUID')
        if port!=443 and not re.fullmatch('[A-Za-z0-9_-]{32}',user['password']):
            raise ValueError('invalid credential')
        users.append(user)
    for u in users:
        for k in ('id','name','password','uuid'):
            if k in u:
                key=(u['port'],k,u[k])
                if key in seen:
                    raise ValueError('duplicate account or credential on the same port')
                seen.add(key)
    return users


def identity(row):
    return row['id']+('@vpn.local' if row['port']==443 else '')


def configs(root,private,users):
    bundle=render(root,private)
    xray=bundle['xray.json']
    sing=bundle['sing-box.json']
    xray['stats']={}
    xray['api']={'tag':'api','listen':ADDRESS['xray'],'services':['StatsService']}
    xray['policy']={'levels':{'0':{'statsUserUplink':True,'statsUserDownlink':True}},
                    'system':{'statsInboundUplink':True,'statsInboundDownlink':True}}
    # Never log destinations, IPs, rejected payloads or client tokens to Docker.
    xray['log']={'loglevel':'none','access':'none','error':'none'}
    client=private['reality']['clients'][0]
    reality=xray['inbounds'][0]
    reality['settings']['clients']=[{**client,'id':u['uuid'],'email':identity(u)} for u in users if u['port']==443]
    # Keep the supervisor's listener checks without publishing an empty inbound.
    if not reality['settings']['clients']:
        reality['listen']='127.0.0.1'
    sing['log']={'disabled':True}
    for inbound in sing['inbounds']:
        port=inbound['listen_port']
        inbound['users']=[{'name':identity(u),'password':u['password'],
                          **({'uuid':u['uuid']} if port==7002 else {})} for u in users if u['port']==port]
        if not inbound['users']:
            inbound['listen']='127.0.0.1'
    sing['experimental']={'v2ray_api':{'listen':ADDRESS['sing-box'],'stats':{
        'enabled':True,'users':[identity(u) for u in users if u['port']!=443],
        'inbounds':[i['tag'] for i in sing['inbounds']]}}}
    return bundle


def link(private,row):
    local=copy.deepcopy(private)
    port=row['port']
    local[SECTIONS[port]].update({k:row[k] for k in ('uuid','password') if k in row})
    original=next(item['uri'] for item in client_links(local) if item['port']==port)
    title='Universal VPN · '+row['name']+' · '+str(port)+' · '+row['id']
    return original.partition('#')[0]+'#'+urllib.parse.quote(title,safe='')
