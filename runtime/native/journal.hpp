#pragma once
#include "ledger.hpp"
struct Statement {
    sqlite3_stmt *s=nullptr;
    Statement(sqlite3* db,const char* sql){check(sqlite3_prepare_v2(db,sql,-1,&s,nullptr)==SQLITE_OK);}
    ~Statement(){sqlite3_finalize(s);}
    void write(const J& row) {
        int i=0;
        for(const auto& value:row) {
            ++i;
            int rc=value.is_string()?sqlite3_bind_text(s,i,value.get_ref<const string&>().c_str(),-1,SQLITE_TRANSIENT):
                sqlite3_bind_int64(s,i,value.get<long long>());
            check(rc==SQLITE_OK);
        }
        check(sqlite3_step(s)==SQLITE_DONE);check(sqlite3_reset(s)==SQLITE_OK);
    }
};
J normalize(const J& item,const std::map<string,int>& ports,long at) {
    string user=item.at("User"),proto=item.at("Proto"),host=item.at("Domain"),ip=item.at("IP");
    check(proto=="udp"||proto=="tcp");
    while(host.ends_with('.')) host.pop_back();
    check(host.size()<=253);
    for(char& c:host) {
        check((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_');
        c=std::tolower(c);
    }
    if(!ip.empty()) {
        unsigned char addr[16];char text[INET6_ADDRSTRLEN];
        int family=ip.find(':')==ip.npos?AF_INET:AF_INET6;
        check(inet_pton(family,ip.c_str(),addr)==1 && inet_ntop(family,addr,text,sizeof text));ip=text;
    }
    check(!ip.empty()||!host.empty());
    auto num=[&](const char* k){auto &v=item.at(k);check(v.is_number_integer()&&v>=0&&v<(1LL<<61));return v.get<long long>();};
    auto minute=num("Minute"),port=num("Port"),start=num("First"),end=num("Last");
    check(port>0&&port<65536&&start/60==minute&&end/60==minute&&start<=end&&end<=at+5);
    return J::array({minute,user,ports.at(user),proto,host,ip,port,start,end,num("Opens"),num("Up"),num("Down")});
}
struct Journal {
    sqlite3* db=nullptr;
    std::mutex mu;
    std::map<string,Clock::time_point> pulses;
    std::deque<J> queue,pending;
    long lost=0,saved=0;
    void sql(const char* sql) {check(sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK);}
    void open_db() {
        check(sqlite3_open_v2(dbfile.c_str(),&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK);
        sql("PRAGMA journal_mode=WAL;PRAGMA secure_delete=ON;PRAGMA synchronous=FULL;PRAGMA busy_timeout=1200;PRAGMA journal_size_limit=1048576");
    }
    ~Journal(){if(db) sqlite3_close(db);}
    void consume(string name,int fd) {
        auto* pipe=fdopen(fd,"r");
        if(!pipe) {close(fd);return;}
        char line[2050];
        while(fgets(line,sizeof line,pipe)) {
            if(line[0]!='{' || strlen(line)>2048) continue;
            J event=J::parse(line,nullptr,false);
            std::lock_guard lock(mu);
            try {
                if(event.is_discarded()) ++lost;
                else if(event.contains("LocalHeartbeat")) {
                    pulses[name]=Clock::now();lost+=event.at("Lost").get<long>();
                } else if(event.contains("User")) {
                    if(queue.size()<32768) queue.push_back(std::move(event));else ++lost;
                }
            } catch(...) {++lost;}
        }
        fclose(pipe);
    }
    bool ready() {
        std::lock_guard lock(mu);
        return db && pulses.size()==2 && std::all_of(pulses.begin(),pulses.end(),[](auto& p){return Clock::now()-p.second<10s;});
    }
    long write(const J& users,const J& ledger,time_t now) {
        tm cal{};localtime_r(&now,&cal);cal.tm_mday=1;cal.tm_hour=cal.tm_min=cal.tm_sec=0;cal.tm_isdst=-1;
        auto first=mktime(&cal);
        long errors;
        {
            std::lock_guard lock(mu);
            while(pending.size()<32768&&!queue.empty()) {pending.push_back(std::move(queue.front()));queue.pop_front();}
            errors=lost;
        }
        std::map<string,int> ports;
        for(auto& u:users) ports[u.at("id")]=u.at("port");
        long missing=errors-saved;
        bool rollover=false;
        sql("BEGIN IMMEDIATE");
        try {
            Statement prior(db,"SELECT month_start,lost FROM status WHERE id=1");
            int rc=sqlite3_step(prior.s);check(rc==SQLITE_ROW||rc==SQLITE_DONE);
            if(rc==SQLITE_ROW) {
                auto old=sqlite3_column_int64(prior.s,0);check(first>=old);
                rollover=old<first;
                if(rollover) Statement(db,"DELETE FROM destinations WHERE first_seen<?").write({first});
                else missing+=sqlite3_column_int64(prior.s,1);
            }
            // A cursor left on SQLITE_ROW blocks the commit hook's WAL checkpoint.
            check(sqlite3_reset(prior.s)==SQLITE_OK);
            Statement dest(db,"INSERT INTO destinations VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(minute,account,proto,domain,ip,remote_port) DO UPDATE SET "
                "first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen),"
                "opens=opens+excluded.opens,up=up+excluded.up,down=down+excluded.down");
            for(auto &item:pending) {
                J row;
                try {row=normalize(item,ports,now);} catch(...) {++missing;continue;}
                if(row.at(7)>=first) dest.write(row);
            }
            auto month=format(now,"%Y-%m");
            auto totals=ledger.at("months").value(month,J::object());
            Statement monthly(db,"INSERT INTO monthly VALUES(?,?,?,?,?,?) ON CONFLICT(month,account) DO UPDATE SET "
                "up=excluded.up,down=excluded.down,name=excluded.name WHERE monthly.up!=excluded.up OR monthly.down!=excluded.down OR monthly.name!=excluded.name");
            for(auto &u:users) {
                auto id=u.at("id").get<string>();auto values=totals.value(id,Totals{});
                monthly.write({month,id,u.at("name"),u.at("port"),values[0],values[1]});
            }
            Statement(db,"INSERT INTO status VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET checked=excluded.checked,month_start=excluded.month_start,lost=excluded.lost").write({now,now,first,missing});
            sql("COMMIT");
        } catch(...) {sqlite3_exec(db,"ROLLBACK",nullptr,nullptr,nullptr);throw;}
        pending.clear();saved=errors;
        if(rollover) sql("PRAGMA wal_checkpoint(TRUNCATE)");
        return missing;
    }
};
