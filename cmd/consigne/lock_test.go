//go:build unix

package main

import "testing"

func TestStateLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	rel, held, err := lockState(dir)
	if err != nil || held {
		t.Fatalf("first lock: %v %v", err, held)
	}
	if _, held2, err := lockState(dir); err != nil || !held2 {
		t.Fatalf("second lock must be refused: held=%v err=%v", held2, err)
	}
	rel()
	rel2, held3, err := lockState(dir)
	if err != nil || held3 {
		t.Fatalf("after release: %v %v", err, held3)
	}
	rel2()
}
