"""Generate Go overlays for two pinned, checksum-verified upstream modules without editing them."""
from pathlib import Path
import json,os,sys

here=Path(__file__).resolve().parent
base=Path(os.environ['LOCAL_SRC'])/'github.com'
out=Path(sys.argv[1]).resolve()
out.mkdir(parents=True,exist_ok=True)
common=(here/'events.go.in').read_text()
def overlay(name,replacements):
    changes={}
    for src,text in replacements.items():
        path=out/(name+'-'+src.name)
        path.write_text(text)
        changes[str(src)]=str(path)
    (out/(name+'.json')).write_text(json.dumps({'Replace':changes}))

def edit(src,anchor,insert):
    assert src.count(anchor)==1,anchor
    return src.replace(anchor,insert)

sg=base/'sagernet/sing-box@v1.14.4'
sgfile=sg/'route/conn.go'
diag=sg/'common/dialer'
udpfile=diag/'default.go'
source=sgfile.read_text()
source=edit(source,'\tserverFirst := sniff.Skip(&metadata)',r'''	if metadata.User != "" {
        host := metadata.Destination.Fqdn
        if metadata.RouteOriginalDestination.Fqdn != "" { host=metadata.RouteOriginalDestination.Fqdn }
        if key, enabled := dialer.LocalTCPUsage(metadata.User, host, remoteConn.RemoteAddr()); enabled {
            conn = bufio.NewCounterConn(conn, []N.CountFunc{key.Up}, []N.CountFunc{key.Down})
        }
    }
    serverFirst := sniff.Skip(&metadata)''')
udp=udpfile.read_text()
anchor='func (d *DefaultDialer) trackPacketConn(ctx context.Context, destination M.Socksaddr, conn net.PacketConn, err error) (net.PacketConn, error) {'
udp=edit(udp,anchor,anchor+'''
    if journalEnabled && err == nil && conn != nil {
        if md := adapter.ContextFrom(ctx); md != nil && md.User != "" && md.Network == "udp" && md.Outbound=="direct" {
            target:=endpoint(md.User,"udp",md.Destination.Fqdn,destination.UDPAddr())
            conn=&monitoredUDP{PacketConn:conn,user:md.User,target:target}
        }
    }''')
sghelper=common.replace('PACKAGE','dialer').replace('EXTRA_IMPORTS','')+'''
func LocalTCPUsage(user,host string,addr net.Addr) (accessKey,bool) {
    if !journalEnabled {return accessKey{},false}
    key:=endpoint(user,"tcp",host,addr)
    key.log(1,0,0)
    return key,true
}
func (k accessKey) Up(n int64){ if n>0 {k.log(0,n,0)} }
func (k accessKey) Down(n int64){ if n>0 {k.log(0,0,n)} }
'''
overlay('sing',{sgfile:source,udpfile:udp,diag/'local_journal.go':sghelper})
xr=base/'xtls/xray-core@v1.260327.0/proxy/freedom'
xf=xr/'freedom.go'
source=xf.read_text()
source=edit(source,'\tdefer conn.Close()\n\terrors.LogInfo(ctx, "connection opened to "',r'''	if journalEnabled && inbound != nil && inbound.User != nil && inbound.User.Email != "" {
        key:=endpoint(inbound.User.Email,"tcp",origTargetAddr.String(),conn.RemoteAddr())
        if destination.Network==net.Network_TCP {
            key.log(1,0,0)
            tracked,ok:=conn.(*stat.CounterConnection)
            if !ok {tracked=&stat.CounterConnection{Connection:conn}}
            tracked.ReadCounter=&journalCounter{key:key,base:tracked.ReadCounter}
            tracked.WriteCounter=&journalCounter{key:key,up:true,base:tracked.WriteCounter}
            conn=tracked
        } else if packet,ok:=stat.TryUnwrapStatsConn(conn).(*internet.PacketConnWrapper);ok {
            key.Proto="udp"
            packet.PacketConn=&monitoredUDP{PacketConn:packet.PacketConn,user:key.User,target:key}
        }
    }
	defer conn.Close()
	errors.LogInfo(ctx, "connection opened to "''')
xhelper=common.replace('PACKAGE','freedom').replace('EXTRA_IMPORTS','"sync/atomic"\n    "github.com/xtls/xray-core/features/stats"')+'''
type journalCounter struct {
    key accessKey
    base stats.Counter
    up bool
    value atomic.Int64
}
func(c *journalCounter) Value()int64{if c.base!=nil{return c.base.Value()};return c.value.Load()}
func(c *journalCounter) Set(n int64)int64{if c.base!=nil{return c.base.Set(n)};return c.value.Swap(n)}
func(c *journalCounter) Add(n int64)int64{
    if n>0 {
        if c.up{ c.key.log(0,n,0) }else{ c.key.log(0,0,n) }
    }
    if c.base!=nil{return c.base.Add(n)}
    return c.value.Add(n)-n
}
'''
overlay('xray',{xf:source,xr/'local_journal.go':xhelper})
