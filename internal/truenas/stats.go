package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// statsSource is the event source of get_app_stats (design §5, D32): one
// event after one 2 s interval. APPS_READ.
const statsSource = SourceAppStats + `:{"interval": 2}`

// statsWait bounds the wait for the first event.
const statsWait = 6 * time.Second

// AppStat is one app's sample from the app.stats event source. Network rates
// are per second (already so in the event); blkio and memory are bytes.
type AppStat struct {
	Name        string
	CPUPercent  float64
	MemoryBytes int64
	NetRxPerSec float64
	NetTxPerSec float64
	BlkioRead   int64
	BlkioWrite  int64
}

// rawStat is the wire shape; unknown fields are ignored.
type rawStat struct {
	AppName string  `json:"app_name"`
	Memory  float64 `json:"memory"`
	Blkio   struct {
		Read  float64 `json:"read"`
		Write float64 `json:"write"`
	} `json:"blkio"`
	CPU      float64 `json:"cpu_usage"`
	Networks []struct {
		Rx float64 `json:"rx_bytes"`
		Tx float64 `json:"tx_bytes"`
	} `json:"networks"`
}

func parseStats(fields json.RawMessage) ([]AppStat, error) {
	var list []rawStat
	if err := json.Unmarshal(fields, &list); err != nil {
		var one rawStat
		if err2 := json.Unmarshal(fields, &one); err2 != nil {
			return nil, fmt.Errorf("truenas: undecodable app.stats event: %w", err)
		}
		list = []rawStat{one}
	}
	out := make([]AppStat, 0, len(list))
	for _, r := range list {
		if r.AppName == "" {
			continue
		}
		s := AppStat{Name: r.AppName, CPUPercent: r.CPU, MemoryBytes: int64(r.Memory),
			BlkioRead: int64(r.Blkio.Read), BlkioWrite: int64(r.Blkio.Write)}
		for _, n := range r.Networks {
			s.NetRxPerSec += n.Rx
			s.NetTxPerSec += n.Tx
		}
		out = append(out, s)
	}
	return out, nil
}

// AppStats reads the first ADDED event (within 6 s) of the app.stats source.
func (c *Client) AppStats(ctx context.Context) ([]AppStat, error) {
	evs, err := c.Collect(ctx, statsSource, CollectOpts{Max: 1, Total: statsWait})
	if err != nil {
		return nil, mapAuthz("app.stats", err)
	}
	for _, ev := range evs {
		if ev.Kind == EventAdded {
			return parseStats(ev.Fields)
		}
	}
	return nil, errors.New("truenas: no app.stats event within 6 s")
}
