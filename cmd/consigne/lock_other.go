//go:build !unix

package main

// lockState: no file locking on this platform; offline commands rely on the user stopping the daemon.
func lockState(dir string) (release func(), held bool, err error) { return func() {}, false, nil }
