//go:build race

package observe

// raceEnabled relaxes latency assertions: the race detector slows the spool encoder by an order of magnitude.
const raceEnabled = true
