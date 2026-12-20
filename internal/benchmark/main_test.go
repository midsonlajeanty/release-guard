package benchmark

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "releaseguard-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("RELEASEGUARD_HOME", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
