//go:build race

package server

// rtRaceEnabled relaxes the allocation assertion of the guarded audio path: under the race detector sync.Pool
// drops items at random, so encoding/json's validator allocates its scanner anew.
const rtRaceEnabled = true
