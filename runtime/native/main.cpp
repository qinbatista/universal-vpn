#include "journal.hpp"
#include "ledger.hpp"

volatile sig_atomic_t done=0;
void quit(int) {done=1;}
struct Core {
    Proc process;std::thread input;
    void stop() {process.end();if(input.joinable()) input.join();}
    ~Core(){stop();}
};
struct Service {
    Journal journal;
    Proc node_api;
    Clock::time_point last_sample{};
    std::map<string,Core> cores;
    std::map<string,string> epochs;
    J state=load(usage), config=render(), rejected=nullptr;
    J render() {return capture({"/usr/bin/python3","-IB","/render.py","serve"},46);}
    void start(const string& k,const J& cfg) {
        string file=k+".json";
        save(run+file,cfg.at("bundle").at(file));
        {std::lock_guard lock(journal.mu);journal.pulses.erase(k);}
        auto &c=cores[k];
        c.process.start({base+"audit/"+k,"run","-c",run+file});
        c.input=std::thread(&Journal::consume,&journal,k,c.process.stream);
        c.process.stream=-1;
        std::array<unsigned char,12> rnd{};
        check(getrandom(rnd.data(),rnd.size(),0)==ssize_t(rnd.size()));
        string token;
        for(unsigned char b:rnd) {char pair[3];snprintf(pair,sizeof pair,"%02x",b);token+=pair;}
        epochs[k]=token;
    }
    void alive() {for(auto& k:names) check(cores.at(k).process.alive());}
    J counters() {return capture({base+"readstats"},3);}
    void verify() {
        for(int i=0;i<45&&!done;i++) {
            alive();
            if(journal.ready()&&listeners()) {
                auto c=counters();
                if(c["xray"].is_object()&&c["sing-box"].is_object()) {
                    J kids=J::array();
                    for(auto& k:names) kids.push_back({{"pid",cores[k].process.pid}});
                    save(run+"children.json",kids);return;
                }
            }
            std::this_thread::sleep_for(150ms);
        }
        check(false);
    }
    bool sample(string event="") {
        string at=format(time(nullptr),"%FT%T%z");at.insert(at.size()-2,":");
        bool ok=false,ready=false;
        J missing=nullptr, deltas=nullptr;
        double interval=0;
        auto& users=config.at("users");
        try {
            auto c=counters();
            auto observed=Clock::now();
            auto changes=account(state,users,c,epochs,at,event);
            ok=c.contains("xray")&&c.at("xray").is_object()&&c.contains("sing-box")&&c.at("sing-box").is_object();
            if(ok&&last_sample!=Clock::time_point{}) {
                interval=std::chrono::duration<double>(observed-last_sample).count();
                deltas=std::move(changes);
            }
            last_sample=observed;
        } catch(...) {ok=false;}
        if(!ok) last_sample={};
        try {missing=journal.write(users,state,time(nullptr));ready=journal.ready();} catch(...) {}
        J ids=J::array();for(auto& u:users) ids.push_back(u.at("id"));
        save(run+"live.json",{{"sample",at},{"journal",ready},{"missing",missing},{"time",wall()},
            {"interval_seconds",interval},{"deltas",deltas},{"ledger_updated",state.at("updated")},
            {"ok",ok},{"rev",config.at("rev")},{"rejected",rejected},{"ids",ids}});
        return ok;
    }
    void reload() {
        J rev;
        try {rev=load(people).at("rev");} catch(...) {return;}
        if(rev==config.at("rev")||rev==rejected) return;
        J candidate;
        try {candidate=render();check(candidate.at("rev")==rev);} catch(...) {rejected=rev;return;}
        if(!sample()) return;
        std::vector<string> changed;
        for(auto& k:names) if(candidate["bundle"][k+".json"]!=config["bundle"][k+".json"]) changed.push_back(k);
        auto replace=[&](const J& cfg){
            for(auto &k:changed) {cores[k].stop();start(k,cfg);}
            verify();
        };
        try {replace(candidate);}
        catch(...) {replace(config);rejected=rev;sample("reverted");return;}
        config=std::move(candidate);rejected=nullptr;sample("activated");
    }
    void serve() {
        journal.open_db();
        for(auto &k:names) start(k,config);
        verify();sample("started");
        const bool with_api=std::filesystem::is_directory("/run/vpn-api");
        auto retry=Clock::now();
        auto next=Clock::now()+2s;
        while(!done) {
            alive();
            if(with_api&&Clock::now()>=retry&&!node_api.alive()) {
                node_api.end();
                node_api.start({"/usr/bin/python3","-IB",base+"node_api.py"});
                retry=Clock::now()+5s;
            }
            if(Clock::now()>=next) {sample();reload();next=Clock::now()+2s;}
            std::this_thread::sleep_for(150ms);
        }
        node_api.end();
        sample("stopped");
    }
    ~Service() {
        cores.clear();
        for(auto file:{"children.json","live.json"}) unlink((run+file).c_str());
    }
};
int main(int argc,char** argv) try {
    umask(0077);
    setenv("TZ","America/Los_Angeles",1);tzset();
    string action=argc>1?argv[1]:"serve";
    if(action=="health") return healthy()?0:1;
    if(action=="check") {
        capture({"/usr/bin/python3","-IB","/render.py","check"},46);
        std::cout<<"Validated all VPN protocol configurations\n";return 0;
    }
    if(action!="serve") return 2;
    signal(SIGTERM,quit);signal(SIGINT,quit);
    setenv("DVPN_LOCAL_USAGE","1",1);
    Service().serve();
} catch(...) {std::cerr<<"VPN operation failed. Private details suppressed.\n";return 1;}
