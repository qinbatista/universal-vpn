"""A non-resetting counter sample and its monthly and daily deltas commit together."""
import copy
from datetime import datetime
from zoneinfo import ZoneInfo
from accounts import CORE, TZ, identity, read, save

LOCAL = ZoneInfo(TZ)
DIRECTIONS = ('uplink','downlink')


def now():
    return datetime.now(LOCAL).isoformat(timespec='seconds')


def init(at):
    return {'schema':1,'since':at,'zone':TZ,'current':at[:7],'months':{},'days':{},
            'events':[],'baseline':{},'updated':None}


def advance(state, at):
    if state.get('schema')!=1 or state['zone']!=TZ or at[:7]<state['current']:
        raise ValueError('invalid state or clock moved backwards')
    if at[:7] != state['current']:
        state.update(current=at[:7],days={},events=[])
        if not state.get('keep_months',True):
            state['months']={}
        return True
    return False


def increment(bucket, period, user, delta):
    counts=bucket.setdefault(period,{}).setdefault(user,[0,0])
    for index,value in enumerate(delta):
        counts[index]+=value


def sample(state,users,readings,epochs,at):
    dirty=advance(state,at)
    for row in users:
        engine=CORE[row['port']]
        values=readings.get(engine)
        if values is None:
            continue
        uid=row['id']
        prefix='user>>>'+identity(row)+'>>>traffic>>>'
        keys=[prefix+d for d in DIRECTIONS]
        if not any(k in values for k in keys):
            continue
        raw=[values.get(k,0) for k in keys]
        if any(type(v)!=int or v<0 for v in raw):
            raise ValueError('invalid counter')
        previous=state['baseline'].get(uid)
        same=previous and previous[0]==epochs[engine]
        delta=[value-previous[1][i] if same and value>=previous[1][i] else value for i,value in enumerate(raw)]
        if same and raw==previous[1]:
            continue
        if sum(delta):
            increment(state['months'],at[:7],uid,delta)
            increment(state['days'],at[:10],uid,delta)
        state['baseline'][uid]=[epochs[engine],raw]
        dirty=True
    if dirty:
        state['updated']=at
    return dirty


class Ledger:
    def __init__(self,path):
        self.path=path
        self.state=read(path)

    def update(self,users,readings,epochs,at,event=None):
        candidate=copy.deepcopy(self.state)
        dirty=sample(candidate,users,readings,epochs,at)
        if event:
            candidate['events'].append([at,event])
            candidate['events']=candidate['events'][-256:]
            dirty=True
        if dirty:
            save(self.path,candidate)
            self.state=candidate


def report(users, state, live, month=None, port=None, name=None, day=None):
    month=month or state['current']
    if day:
        bucket=state['days'].get(day,{})
    else:
        bucket=state['months'].get(month,{})
    items=[]
    for row in users:
        if (port and port!=row['port']) or (name and name!=row['name']):
            continue
        up,down=bucket.get(row['id'],[0,0])
        items.append({'id':row['id'],'name':row['name'],'port':row['port'],'up':up,'down':down,'total':up+down})
    return {'since':state['since'],'zone':state['zone'],'period':day or month,
            'updated':state['updated'],'sample':live['sample'],'ok':live['ok'],
            'accounts':items,'total':sum(i['total'] for i in items)}
