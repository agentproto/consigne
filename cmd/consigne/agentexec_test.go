package main

import "testing"

func TestAgentExecMode(t *testing.T) {
	for _, c := range []struct {
		flag string
		uid  int
		uids []int
		pub  bool
		off  bool
		err  bool
	}{
		{"", 501, nil, false, false, false},
		{"", 501, nil, true, true, false}, // public socket, any local user
		{"", 501, []int{501}, true, false, false},
		{"", 501, []int{502}, false, true, false},
		{"on", 501, []int{502}, true, false, false},
		{"off", 501, nil, false, true, false},
		{"maybe", 501, nil, false, false, true},
	} {
		off, why, err := agentExecMode(c.flag, c.uid, c.uids, c.pub)
		if (err != nil) != c.err || off != c.off || (err == nil && why == "") {
			t.Errorf("%+v: off=%v why=%q err=%v", c, off, why, err)
		}
	}
}
