package tools

import (
	"testing"
)

func TestOSVUnreadableLockfile(t *testing.T) {
	out := Output{Stderr: []byte("Scanning dir /p\nError during extraction: (extracting as javascript/packagelockjson) p/b/package-lock.json: could not extract: unexpected end of JSON input\n")}
	osvUnreadable("/p", &out)
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "b/package-lock.json" {
		t.Fatalf("%+v", out.Unanalyzed)
	}
}
