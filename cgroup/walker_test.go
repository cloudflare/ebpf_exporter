package cgroup

import (
	"fmt"
	"os"
	"testing"
)

func TestWalkerMonitorForgetsRemoved(t *testing.T) {
	path := t.TempDir()

	removedPath := fmt.Sprintf("%s/%s", path, "removed")
	if err := os.Mkdir(removedPath, 0755); err != nil {
		t.Fatalf("Error creating %q: %v", removedPath, err)
	}

	m, err := newWalkerMonitor(path)
	if err != nil {
		t.Fatal(err)
	}

	removedID, err := inode(removedPath)
	if err != nil {
		t.Fatalf("Error resolving %q: %v", removedPath, err)
	}

	if err := os.Remove(removedPath); err != nil {
		t.Fatalf("Error removing %q: %v", removedPath, err)
	}

	addedPath := fmt.Sprintf("%s/%s", path, "added")
	if err := os.Mkdir(addedPath, 0755); err != nil {
		t.Fatalf("Error creating %q: %v", addedPath, err)
	}

	addedID, err := inode(addedPath)
	if err != nil {
		t.Fatalf("Error resolving %q: %v", addedPath, err)
	}

	resolved := m.Resolve(addedID)
	if resolved != addedPath {
		t.Fatalf("Expected %q, got %q", addedPath, resolved)
	}

	resolved = m.Resolve(removedID)
	if resolved != removedPath {
		t.Fatalf("Expected removed %q until garbage collected, got %q", removedPath, resolved)
	}

	m.observer.gc(true)

	resolved = m.Resolve(removedID)
	if resolved != "" {
		t.Fatalf("Expected removed %q to be garbage collected, got %q", removedPath, resolved)
	}
}

func TestWalkerMonitorCachesMissing(t *testing.T) {
	path := t.TempDir()

	m, err := newWalkerMonitor(path)
	if err != nil {
		t.Fatal(err)
	}

	missingName := m.Resolve(88888888888)
	if missingName != "" {
		t.Fatalf("Expected empty string for a missing inode, got %q", missingName)
	}

	addedPath := fmt.Sprintf("%s/%s", path, "added")
	if err := os.Mkdir(addedPath, 0755); err != nil {
		t.Fatalf("Error creating %q: %v", addedPath, err)
	}

	addedID, err := inode(addedPath)
	if err != nil {
		t.Fatalf("Error resolving %q: %v", addedPath, err)
	}

	missingName = m.Resolve(88888888888)
	if missingName != "" {
		t.Fatalf("Expected empty string for a missing inode, got %q", missingName)
	}

	if _, ok := m.observer.inodeToPath[addedID]; ok {
		t.Fatalf("Expected no walk for a recently missing inode, but %q was picked up", addedPath)
	}
}
