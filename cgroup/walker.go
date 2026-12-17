package cgroup

import (
	"errors"
	"io/fs"
	"log"
	"path/filepath"
	"sync"
	"time"
)

type walkerMonitor struct {
	path     string
	observer *observer
	lock     sync.Mutex
	missing  map[int]time.Time
}

func newWalkerMonitor(path string) (*walkerMonitor, error) {
	mapping, err := walk(path)
	if err != nil {
		return nil, err
	}

	return &walkerMonitor{path: path, observer: newObserver(mapping), missing: map[int]time.Time{}}, nil
}

func (m *walkerMonitor) Resolve(id int) string {
	// Try to resolve in cache first
	if path := m.observer.lookup(id); path != "" {
		return path
	}

	m.lock.Lock()
	defer m.lock.Unlock()

	// IDs can remain in BPF maps after their cgroups disappear.
	now := time.Now()
	if lastUsed, ok := m.missing[id]; ok && now.Sub(lastUsed) < gcTTL {
		m.missing[id] = now
		return ""
	}

	// Refresh mapping to see if we a new cgroup appeared since last time
	if mapping, err := walk(m.path); err != nil {
		log.Printf("Error refreshing mapping: %v", err)
	} else {
		m.observer.sync(mapping)
		m.forgetExpiredMissing()
	}

	// If no new cgroup appeared, cache negative resolution to prevent constant refreshes
	path := m.observer.lookup(id)
	if path == "" {
		m.missing[id] = time.Now()
	}

	return path
}

func (m *walkerMonitor) forgetExpiredMissing() {
	now := time.Now()
	for id, lastUsed := range m.missing {
		if now.Sub(lastUsed) >= gcTTL {
			delete(m.missing, id)
		}
	}
}

func (m *walkerMonitor) SubscribeCgroupChange(_ chan<- ChangeNotification) error {
	return ErrCgroupIDMapUnsupported
}

func walk(dir string) (map[int]string, error) {
	mapping := map[int]string{}

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// Things can disappear from under us, that's fine
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}

			return err
		}

		if !entry.IsDir() {
			return nil
		}

		inode, err := inode(path)
		if err != nil {
			// Things can disappear here too
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("Error resolving inode for %q: %v", path, err)
			}

			return nil
		}

		mapping[inode] = path

		return nil
	})

	return mapping, err
}
