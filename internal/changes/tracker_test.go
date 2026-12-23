package changes

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// hungSource answers every read at once except Pools, which waits for release.
type hungSource struct {
	release chan struct{}
	done    chan string
}

func (s *hungSource) Snapshot() ([]truenas.Alert, uint64, truenas.State) {
	return nil, 0, truenas.State{}
}
func (s *hungSource) Apps(context.Context) ([]truenas.App, error) { return nil, nil }
func (s *hungSource) Pools(context.Context) ([]truenas.Pool, error) {
	<-s.release
	return nil, errors.New("late")
}
func (s *hungSource) SnapshotTasks(context.Context) ([]truenas.SnapshotTask, error) {
	s.done <- "tasks"
	return nil, nil
}
func (s *hungSource) UpdateStatus(context.Context) (truenas.UpdateStatus, error) {
	s.done <- "update"
	return truenas.UpdateStatus{}, nil
}
func (s *hungSource) RebootInfo(context.Context) (truenas.RebootInfo, error) {
	s.done <- "reboot"
	return truenas.RebootInfo{}, nil
}
func (s *hungSource) Certificates(context.Context) ([]truenas.Certificate, error) {
	s.done <- "certs"
	return nil, nil
}

func (s *hungSource) VMs(context.Context) ([]truenas.VM, error) { return nil, nil }

// A hung read must not delay the others (D33, #73), and each read keeps its
// own flag: the hung one fails alone.
func TestReadHealthHungReadDoesNotDelayOthers(t *testing.T) {
	src := &hungSource{release: make(chan struct{}), done: make(chan string, 4)}
	tr := &Tracker{Source: src}
	res := make(chan *HealthReads, 1)
	go func() { res <- tr.readHealth(context.Background()) }()
	for i := 0; i < 4; i++ {
		select {
		case <-src.done:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of 4 reads ran while pool.query hung", i)
		}
	}
	select {
	case <-res:
		t.Fatal("readHealth returned before the hung read")
	default:
	}
	close(src.release)
	select {
	case h := <-res:
		if h.PoolsOK || !h.TasksOK || !h.SystemOK || !h.CertsOK {
			t.Fatalf("flags: %+v", h)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readHealth did not return")
	}
}
