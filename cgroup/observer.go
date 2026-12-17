package cgroup

import (
	"sync"
	"time"
)

const gcInterval = time.Minute
const gcTTL = time.Minute * 10

type resolved struct {
	dead time.Time // time of last use, zero if the path is alive
	path string
}

// observer keeps track of inode -> path mappings and removes the ones that are no longer
// present after they exceed their garbage collection time to live.
type observer struct {
	lock        sync.Mutex
	inodeToPath map[int]*resolved
	pathToInode map[string]int
	cgroupChans []chan<- ChangeNotification
}

func newObserver(initial map[int]string) *observer {
	observer := observer{
		lock:        sync.Mutex{},
		inodeToPath: map[int]*resolved{},
		pathToInode: map[string]int{},
		cgroupChans: []chan<- ChangeNotification{},
	}

	for inode, name := range initial {
		observer.add(inode, name)
	}

	go func() {
		for {
			time.Sleep(gcInterval)
			observer.gc(false)
		}
	}()

	return &observer
}

func (o *observer) gc(force bool) {
	o.lock.Lock()
	defer o.lock.Unlock()

	now := time.Now()

	remove := []int{}

	for inode, r := range o.inodeToPath {
		if r.dead.IsZero() {
			continue
		}

		if now.Sub(r.dead) > gcTTL || force {
			remove = append(remove, inode)
		}
	}

	for _, inode := range remove {
		path := o.inodeToPath[inode].path
		delete(o.inodeToPath, inode)

		// A newer cgroup may have taken over the same path since
		if o.pathToInode[path] == inode {
			delete(o.pathToInode, path)
		}
	}
}

func (o *observer) add(inode int, path string) {
	o.lock.Lock()
	defer o.lock.Unlock()

	o.addLocked(inode, path)
}

// addLocked is add for callers that already hold the lock
func (o *observer) addLocked(inode int, path string) {
	r := &resolved{
		dead: time.Time{},
		path: path,
	}

	existing, ok := o.inodeToPath[inode]
	if ok {
		delete(o.pathToInode, existing.path)
	}

	o.inodeToPath[inode] = r
	o.pathToInode[path] = inode
	for _, ch := range o.cgroupChans {
		ch <- ChangeNotification{
			ID:   inode,
			Path: path,
		}
	}
}

// sync adds mappings from a snapshot of all present cgroups and marks the ones
// missing from it as dead, so that they are garbage collected once unused
func (o *observer) sync(present map[int]string) {
	o.lock.Lock()
	defer o.lock.Unlock()

	for inode, path := range present {
		o.addLocked(inode, path)
	}

	now := time.Now()

	for inode, r := range o.inodeToPath {
		if _, ok := present[inode]; !ok && r.dead.IsZero() {
			r.dead = now
		}
	}
}

func (o *observer) remove(path string) {
	o.lock.Lock()
	defer o.lock.Unlock()

	inode, ok := o.pathToInode[path]
	if !ok {
		return
	}

	r := o.inodeToPath[inode]
	r.dead = time.Now()
	for _, ch := range o.cgroupChans {
		ch <- ChangeNotification{
			ID:     inode,
			Path:   path,
			Remove: true,
		}
	}
}

func (o *observer) lookup(inode int) string {
	o.lock.Lock()
	defer o.lock.Unlock()

	r, ok := o.inodeToPath[inode]
	if !ok {
		return ""
	}

	if !r.dead.IsZero() {
		r.dead = time.Now()
	}

	return r.path
}

func (o *observer) subscribeCgroupChange(ch chan<- ChangeNotification) error {
	o.cgroupChans = append(o.cgroupChans, ch)
	// send the initial cgroup mapping
	go func() {
		for path, inode := range o.pathToInode {
			ch <- ChangeNotification{
				ID:   inode,
				Path: path,
			}
		}
	}()
	return nil
}
