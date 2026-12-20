// Read cumulative counters on the two private loopback endpoints. Never reset them.
package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	stats "github.com/sagernet/sing-box/experimental/v2rayapi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func read(addr string, service string) map[string]int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	client, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil
	}
	defer client.Close()
	var r stats.QueryStatsResponse
	if err = client.Invoke(ctx, "/"+service+"/QueryStats", &stats.QueryStatsRequest{}, &r); err != nil {
		return nil
	}
	counters := map[string]int64{}
	for _, c := range r.Stat {
		counters[c.Name] = c.Value
	}
	return counters
}

func main() {
	one := make(chan map[string]int64, 1)
	go func() { one <- read("127.0.0.1:18443", "xray.app.stats.command.StatsService") }()
	other := read("127.0.0.1:18700", "v2ray.core.app.stats.command.StatsService")
	if err := json.NewEncoder(os.Stdout).Encode(map[string]map[string]int64{"xray": <-one, "sing-box": other}); err != nil {
		os.Exit(1)
	}
}
