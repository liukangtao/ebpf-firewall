package version

import "testing"

func TestString(t *testing.T) {
	origVersion, origCommit, origBuildTime := Version, Commit, BuildTime
	t.Cleanup(func() {
		Version, Commit, BuildTime = origVersion, origCommit, origBuildTime
	})

	if got := String("efctl"); got == "" {
		t.Fatal("expected non-empty default version string")
	}

	Version = "v1.2.3"
	Commit = "abc1234"
	BuildTime = "2026-12-15T10:00:00Z"

	want := "efd version v1.2.3 (commit=abc1234, built=2026-12-15T10:00:00Z)"
	if got := String("efd"); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
