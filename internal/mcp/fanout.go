package mcp

import "sync"

// forEachLimit runs fn(i) for every i in [0, n), at most limit at a time
// (limit <= 0: all at once), and returns when all have ended. fn records
// its own result and error, by index. A panic in fn is carried to the
// caller's goroutine, where the recovery middleware turns it into a tool
// error; a panic in a bare goroutine would end the process.
func forEachLimit(n, limit int, fn func(i int)) {
	if n <= 0 {
		return
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		panicked any
	)
	sem := make(chan struct{}, limit)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if p := recover(); p != nil {
					mu.Lock()
					if panicked == nil {
						panicked = p
					}
					mu.Unlock()
				}
			}()
			fn(i)
		}()
	}
	wg.Wait()
	if panicked != nil {
		panic(panicked)
	}
}
