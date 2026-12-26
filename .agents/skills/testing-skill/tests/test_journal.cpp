// Run with an empty, disposable directory on the native VPN build image.
#include "journal.hpp"

int main(int argc, char** argv) {
    check(argc == 2);
    const string path = argv[1];
    check(!std::filesystem::exists(path));
    Journal log;
    check(sqlite3_open(path.c_str(), &log.db) == SQLITE_OK);
    log.sql("PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=8;PRAGMA journal_size_limit=65536;");
    log.sql("CREATE TABLE status(id INTEGER PRIMARY KEY,started,checked,month_start,lost);"
            "CREATE TABLE monthly(month,account,name,port,up,down,PRIMARY KEY(month,account));"
            "CREATE TABLE destinations(minute,account,port,proto,domain,ip,remote_port,first_seen,last_seen,"
            "opens,up,down,PRIMARY KEY(minute,account,proto,domain,ip,remote_port));");
    const J ledger={{"months",J::object()}};
    const J users=J::array();
    constexpr long start = 1705320000;
    log.lost=3;
    for (int i=0;i<256;++i) check(log.write(users,ledger,start+i)==3);
    const auto bytes=std::filesystem::file_size(path+"-wal");
    std::cout << "256 commits, WAL bytes " << bytes << std::endl;
    check(bytes<=65536);
    {
        Statement row(log.db,"SELECT checked,lost FROM status WHERE id=1");
        check(sqlite3_step(row.s)==SQLITE_ROW);
        check(sqlite3_column_int64(row.s,0)==start+255 && sqlite3_column_int64(row.s,1)==3);
    }
    check(log.write(users,ledger,start+32*86400)==0);
    check(std::filesystem::file_size(path+"-wal")==0);
}
