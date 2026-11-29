//go:build !race

package usbccidtest_test

// qaRace is true under the race detector, which makes every loop of the long tests many times slower: they trim themselves, as under -short.
const qaRace = false
