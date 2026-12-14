package version

import "testing"

func TestOrdering(t *testing.T) {
	cases := []struct {
		e    Ecosystem
		a, b string
		want int
	}{
		{Plain, "1.10.0", "1.9.0", 1},
		{Wren, "1.0.0-rc.2", "1.0.0-rc.10", -1},
		{Wren, "1.0.0-1", "1.0.0-a", 1},
		{Wren, "1.0.0+one", "1.0.0+two", 0},
		{Heron, "2.0", "2.0.0", 0},
		{Heron, "1!1.0.dev1", "1!1.0a1", -1},
		{Heron, "1.0rc1", "1.0", -1},
		{Heron, "1.0", "1.0.post1", -1},
		{Crane, "1.2~rc1", "1.2", -1},
		{Crane, "1.2-0002", "1.2-2", 0},
		{Crane, "1.10+dfsg.1", "1.9+dfsg.1", 1},
		{Crane, "1.2", "1.2-0", 0},
	}
	for _, tc := range cases {
		got, err := Compare(tc.e, tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%s,%q,%q) = %d, %v; want %d", tc.e, tc.a, tc.b, got, err, tc.want)
		}
	}
}

func TestRejectMalformed(t *testing.T) {
	for _, tc := range []struct {
		e Ecosystem
		s string
	}{
		{Plain, "01.0.0"}, {Plain, "1.2"}, {Wren, "1.0.0-0000000000"}, {Wren, "1.0.0-rc..1"},
		{Heron, "1.2.3.4.5.6"}, {Heron, "1.0.dev"}, {Crane, "x1.0"}, {Crane, "1.0-"},
		{Crane, "1.1234567890"}, {Plain, "1.0.0" + string(make([]byte, 62))},
	} {
		if err := Validate(tc.e, tc.s); err == nil {
			t.Errorf("Validate(%s,%q) unexpectedly succeeded", tc.e, tc.s)
		}
	}
}

func TestVersionLength(t *testing.T) {
	if err := Validate(Plain, "1.0.0"+string(make([]byte, 60))); err == nil {
		t.Fatal("accepted version longer than 64 bytes")
	}
}
