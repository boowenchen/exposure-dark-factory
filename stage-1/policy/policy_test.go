package policy

import (
	"fmt"
	"math/rand"
	"testing"
)

func v(s string) Version {
	x, ok := ParseVersion(s)
	if !ok {
		panic(s)
	}
	return x
}

func vp(s string) *Version { x := v(s); return &x }

func TestParseVersion(t *testing.T) {
	for s, ok := range map[string]bool{"0.0.0": true, "1.10.0": true, "999999999.0.1": true,
		"01.0.0": false, "1.0": false, "1.0.0.0": false, "1000000000.0.0": false, "1.0.x": false,
		"": false, " 1.0.0": false, "1..0": false, "+1.0.0": false} {
		if _, got := ParseVersion(s); got != ok {
			t.Errorf("%q: %v", s, got)
		}
	}
	if !v("1.9.0").Less(v("1.10.0")) || v("1.10.0").String() != "1.10.0" {
		t.Error("order")
	}
}

// The spec's sample: libz 1.0.0 and 1.2.0, A1 [1.0.0, 1.2.0) on d1 running 1.0.0.
func sample() *Input {
	return &Input{Day: 0, Slots: 1,
		Deployments: map[string]*Deployment{"d1": {ID: "d1", Criticality: 3,
			Windows: [7]bool{true}, Packages: map[string]Version{"libz": v("1.0.0")}}},
		Advisories: map[string]*Advisory{"A1": {ID: "A1", Package: "libz",
			Ranges: []Range{{vp("1.0.0"), vp("1.2.0")}}, Severity: 75, Likelihood: 100}},
		Releases:  map[string][]Version{"libz": {v("1.2.0"), v("1.0.0")}},
		Exposures: []Exposure{{"d1", "A1", 0, 30}}}
}

func TestSample(t *testing.T) {
	in := sample()
	for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
		ups := f(in)
		if len(ups) != 1 || ups[0] != (Upgrade{"d1", "libz", v("1.2.0")}) {
			t.Errorf("%s: %v", name, ups)
		}
		if err := Check(in, ups); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if Check(in, nil) == nil {
		t.Error("an empty plan with a closable exposure passed rule 4")
	}
	in.Slots = 0
	if Check(in, nil) != nil || len(Plan(in)) != 0 {
		t.Error("zero slots")
	}
	in.Slots, in.Day = 1, 1 // outside the window
	if len(Plan(in)) != 0 || Check(in, nil) != nil {
		t.Error("outside the window")
	}
	if Check(in, []Upgrade{{"d1", "libz", v("1.2.0")}}) == nil {
		t.Error("an upgrade outside the window passed")
	}
}

// random worlds: Plan and Baseline always pass Check, and are deterministic.
func TestRandomWorlds(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for trial := 0; trial < 300; trial++ {
		in := &Input{Day: r.Intn(30), Slots: r.Intn(8), Deployments: map[string]*Deployment{},
			Advisories: map[string]*Advisory{}, Releases: map[string][]Version{}}
		pkgs := []string{"a", "b", "c"}
		for _, p := range pkgs {
			for i := 0; i < 1+r.Intn(5); i++ {
				in.Releases[p] = append(in.Releases[p], Version{1, uint64(r.Intn(6)), 0})
			}
		}
		for i := 0; i < 1+r.Intn(6); i++ {
			d := &Deployment{ID: fmt.Sprintf("d%d", i), Criticality: 1 + r.Intn(5),
				Packages: map[string]Version{}}
			d.Windows[r.Intn(7)], d.Windows[r.Intn(7)] = true, true
			for _, p := range pkgs {
				if r.Intn(2) == 0 {
					rs := in.Releases[p]
					d.Packages[p] = rs[r.Intn(len(rs))]
				}
			}
			in.Deployments[d.ID] = d
		}
		for i := 0; i < r.Intn(6); i++ {
			lo := Version{1, uint64(r.Intn(4)), 0}
			hi := Version{1, lo.Minor + 1 + uint64(r.Intn(3)), 0}
			a := &Advisory{ID: fmt.Sprintf("A%d", i), Package: pkgs[r.Intn(3)],
				Ranges: []Range{{&lo, &hi}}, Severity: r.Intn(101), Likelihood: r.Intn(1001)}
			if r.Intn(4) == 0 {
				day := r.Intn(30)
				a.ExploitedDay = &day
			}
			in.Advisories[a.ID] = a
		}
		for _, d := range in.Deployments {
			for _, a := range in.Advisories {
				if run, ok := d.Packages[a.Package]; ok && a.Covers(run) {
					in.Exposures = append(in.Exposures, Exposure{d.ID, a.ID, 0, band(a.Severity)})
				}
			}
		}
		for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
			ups := f(in)
			if err := Check(in, ups); err != nil {
				t.Fatalf("trial %d %s: %v", trial, name, err)
			}
			if fmt.Sprint(ups) != fmt.Sprint(f(in)) {
				t.Fatalf("trial %d %s: not deterministic", trial, name)
			}
		}
	}
}
