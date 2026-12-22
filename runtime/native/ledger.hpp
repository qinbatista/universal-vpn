#pragma once
#include "platform.hpp"
using Totals=std::array<long long,2>;
void add(J& bucket,string period,string id,const Totals& delta) {
    auto& dst=bucket[period][id];
    if(dst.is_null()) dst=Totals{};
    for(int i=0;i<2;i++) dst[i]=dst[i].get<long long>()+delta[i];
}
J account(J& ledger,const J& users,const J& counts,const std::map<string,string>& epochs,
          const string& at,const string& event) {
    J next=ledger;
    J deltas=J::object();
    string month=at.substr(0,7);
    check(next.at("schema")==1&&next.at("zone")=="America/Los_Angeles"&&next.at("current")<=month);
    bool changed=next.at("current")!=month;
    if(changed) {
        next["current"]=month;next["days"]=J::object();next["events"]=J::array();
        if(!next.value("keep_months",true)) next["months"]=J::object();
    }
    for(auto& u:users) {
        string id=u.at("id"),engine=u.at("port")==443?"xray":"sing-box";
        if(!counts.contains(engine)||counts[engine].is_null()) continue;
        auto &values=counts[engine];
        auto prefix="user>>>"+id+(engine=="xray"?"@vpn.local":"")+">>>traffic>>>";
        if(!values.contains(prefix+"uplink")&&!values.contains(prefix+"downlink")) continue;
        auto epoch=epochs.at(engine);
        auto &prior=next["baseline"][id];
        bool same=prior.is_array()&&prior.at(0)==epoch;
        Totals raw{},delta{};
        for(int i=0;i<2;i++) {
            auto key=prefix+(i?"downlink":"uplink");
            if(values.contains(key)) {
                check(values[key].is_number_integer());raw[i]=values[key].get<long long>();check(raw[i]>=0);
            }
            auto before=same?prior.at(1).at(i).get<long long>():0;
            delta[i]=raw[i]>=before?raw[i]-before:raw[i];
        }
        if(same&&prior[1]==raw) continue;
        if(delta[0]||delta[1]) {
            add(next["months"],month,id,delta);add(next["days"],at.substr(0,10),id,delta);
            deltas[id]=delta;
        }
        prior=J::array({epoch,raw});changed=true;
    }
    if(changed) next["updated"]=at;
    if(!event.empty()) {
        auto &events=next["events"];events.push_back(J::array({at,event}));
        while(events.size()>256) events.erase(events.begin());
        changed=true;
    }
    if(changed){save(usage,next);ledger=std::move(next);}
    return deltas;
}
