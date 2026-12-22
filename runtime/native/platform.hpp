#pragma once
#include <set>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <deque>
#include <mutex>
#include <thread>
#include <sstream>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/random.h>
#include <signal.h>
#include <unistd.h>
#include <sqlite3.h>
using J=nlohmann::json;
using std::string;
using namespace std::chrono_literals;
using Clock=std::chrono::steady_clock;
const string base="/opt/vpn-meter/",run="/run/dockervpn/",people="/run/vpn-accounts/accounts.json",
             usage="/var/lib/dockervpn/usage.json",dbfile="/var/log/universal-vpn/access.sqlite3";
const std::array<string,2> names{"xray","sing-box"};
void check(bool ok) {if(!ok) throw std::runtime_error("service check failed");}
double wall() {return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();}
string format(time_t t,const char* fmt) {
    char buf[64]; tm local{};
    localtime_r(&t,&local);
    check(strftime(buf,sizeof buf,fmt,&local)>0);
    return buf;
}
J load(const string &p) {
    struct stat st{};
    check(!lstat(p.c_str(),&st) && S_ISREG(st.st_mode) && !(st.st_mode&077));
    return J::parse(std::ifstream(p));
}
void save(const string& p,const J& value) {
    string body=value.dump()+"\n",tmp=p+".XXXXXX";
    int fd=mkstemp(tmp.data()); check(fd>=0);
    bool ok=write(fd,body.data(),body.size())==ssize_t(body.size()) && !fsync(fd);
    ok=!close(fd)&&ok;
    if(!ok||rename(tmp.c_str(),p.c_str())) {unlink(tmp.c_str());check(false);}
    fd=open(std::filesystem::path(p).parent_path().c_str(),O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    check(fd>=0);ok=!fsync(fd);close(fd);check(ok);
}
struct Proc {
    pid_t pid=-1; int stream=-1;
    void start(std::vector<string> args) {
        int out[2];check(!pipe2(out,O_CLOEXEC));
        std::vector<char*> argv;
        for(auto &s:args) argv.push_back(s.data());
        argv.push_back(nullptr);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0);
        posix_spawn_file_actions_adddup2(&actions,out[1],1);
        posix_spawn_file_actions_addopen(&actions,2,"/dev/null",O_WRONLY,0);
        int rc=posix_spawn(&pid,argv[0],&actions,nullptr,argv.data(),environ);
        posix_spawn_file_actions_destroy(&actions); close(out[1]);
        if(rc) {close(out[0]);pid=-1;check(false);}
        stream=out[0];
    }
    bool alive() {
        if(pid<=0) return false;
        int status{};int result=waitpid(pid,&status,WNOHANG);
        if(!result || (result<0&&errno==EINTR)) return true;
        pid=-1;return false;
    }
    void end() {
        if(alive()) {
            kill(pid,SIGTERM);
            for(int i=0;i<100&&alive();i++) std::this_thread::sleep_for(50ms);
            if(pid>0) {kill(pid,SIGKILL);while(waitpid(pid,nullptr,0)<0&&errno==EINTR){}pid=-1;}
        }
        if(stream>=0) {close(stream);stream=-1;}
    }
    ~Proc(){end();}
};
J capture(std::vector<string> args,int timeout) {
    Proc p;p.start(args);
    string out;char buf[8192];
    auto deadline=Clock::now()+std::chrono::seconds(timeout);
    for(;;) {
        int ms=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-Clock::now()).count();
        pollfd fd{p.stream,POLLIN,0};
        check(ms>0 && poll(&fd,1,ms)>0);
        auto n=read(fd.fd,buf,sizeof buf);check(n>=0);
        if(!n) break;
        out.append(buf,n);check(out.size()<16*1024*1024);
    }
    int s;
    check(waitpid(p.pid,&s,0)==p.pid);p.pid=-1;
    check(WIFEXITED(s) && WEXITSTATUS(s)==0);
    return J::parse(out);
}
bool listeners() {
    std::set<unsigned> tcp{443,7003,18443,18700},udp{7000,7001,7002};
    for(string proto:{"tcp","tcp6","udp","udp6"}) {
        std::ifstream in("/proc/net/"+proto);string line;
        std::getline(in,line);
        while(std::getline(in,line)) {
            std::istringstream row(line);string id,local,remote,state;
            if(!(row>>id>>local>>remote>>state)) continue;
            if(proto[0]=='t'&&state!="0A") continue;
            (proto[0]=='t'?tcp:udp).erase(std::stoul(local.substr(local.find(':')+1),nullptr,16));
        }
    }
    return tcp.empty()&&udp.empty();
}
bool api_listening() {
    if(!std::filesystem::is_directory("/run/vpn-api")) return true;
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0) return false;
    sockaddr_un address{AF_UNIX,"/run/vpn-api/nodes.sock"};
    bool ready=connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof address)==0;
    close(fd);
    return ready;
}
bool healthy() {
    J kids=load(run+"children.json"),live=load(run+"live.json");
    for(auto &item:kids) if(kill(item.at("pid").get<int>(),0)) return false;
    auto age=wall()-live.at("time").get<double>();
    return kids.size()==2&&live.at("ok")==true&&live.value("journal",false)&&age>=0&&age<15&&listeners()&&api_listening();
}
