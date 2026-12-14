package policy

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

var (
	libz   = Pkg{Wren, "libz"}
	api    = Pkg{Wren, "api"}
	worker = Pkg{Wren, "worker"}
)

func req(p Pkg, lo, hi *Version) Requirement { return Requirement{p, Range{lo, hi}} }

// The stage-3 spec's example: libz 1.0.0 (1), 1.1.0 (2), 2.0.0 (3); api and worker 1.0.0
// (1) require libz below 1.1.0; api 2.0.0 (2) requires libz >= 1.1.0; worker 2.0.0 (2)
// requires libz in [1.1.0, 2.0.0). An advisory covers libz below 1.1.0.
func specExample(slots int) *Input {
	in := &Input{Day: 0, Slots: slots, Deployments: map[string]*Deployment{
		"d1": dep("d1", 3, map[Pkg]Version{libz: 1, api: 1, worker: 1})},
		Advisories: map[string]*Advisory{"A1": {ID: "A1", Pkg: libz,
			Ranges: []Range{{nil, vp(2)}}, Severity: 80}},
		Releases: map[Pkg][]Release{
			libz: rels(1, 2, 3),
			api: {{Version: 1, Requires: []Requirement{req(libz, nil, vp(2))}},
				{Version: 2, Requires: []Requirement{req(libz, vp(2), nil)}}},
			worker: {{Version: 1, Requires: []Requirement{req(libz, nil, vp(2))}},
				{Version: 2, Requires: []Requirement{req(libz, vp(2), vp(3))}}},
		}}
	exposures(in)
	return in
}

func TestSpecExample(t *testing.T) {
	in := specExample(3)
	want := "[{d1 {wren api} 2} {d1 {wren libz} 2} {d1 {wren worker} 2}]"
	for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
		ups := f(in)
		sort.Slice(ups, func(i, j int) bool { return ups[i].Pkg.Less(ups[j].Pkg) })
		if fmt.Sprint(ups) != want {
			t.Errorf("%s: %v, want %s", name, ups, want)
		}
		if err := Check(in, ups); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if Check(in, nil) == nil {
		t.Error("an empty plan with 3 slots passed rule 4")
	}
	if Check(in, []Upgrade{{"d1", libz, 2}}) == nil {
		t.Error("libz alone breaks api and worker but passed")
	}
	if Check(in, []Upgrade{{"d1", api, 2}, {"d1", libz, 3}, {"d1", worker, 2}}) == nil {
		t.Error("libz 2.0.0 breaks worker 2.0.0 but passed")
	}
	in = specExample(2)
	if err := Check(in, nil); err != nil {
		t.Errorf("2 slots: empty plan refused: %v", err)
	}
	if ups := Baseline(in); len(ups) != 0 {
		t.Errorf("2 slots: baseline %v", ups)
	}
	if ups := Plan(in); len(ups) != 0 {
		t.Errorf("2 slots: plan %v", ups)
	}
}

// A requirement on a package the deployment does not run never holds, and a requirement of
// an unmoved package on an unmoved package is not the plan's business.
func TestRequirementOnMissingPackage(t *testing.T) {
	in := specExample(3)
	in.Releases[api] = append(in.Releases[api], Release{Version: 3,
		Requires: []Requirement{req(Pkg{Wren, "ghost"}, nil, nil)}})
	if Check(in, []Upgrade{{"d1", api, 3}, {"d1", libz, 2}, {"d1", worker, 2}}) == nil {
		t.Error("api 3 requires a package d1 does not run, but passed")
	}
	// d1 already runs api 1 that requires libz < 2; an unrelated plain upgrade is fine.
	in.Deployments["d1"].Packages[plainLibz] = 1
	in.Releases[plainLibz] = rels(1, 2)
	in.Advisories["A2"] = &Advisory{ID: "A2", Pkg: plainLibz, Ranges: []Range{{nil, vp(2)}},
		Severity: 10}
	exposures(in)
	in.Slots = 1
	if err := Check(in, []Upgrade{{"d1", plainLibz, 2}}); err != nil {
		t.Error(err)
	}
}

func reqInput(r *rand.Rand) *Input {
	pkgs := []Pkg{{Wren, "a"}, {Wren, "b"}, {Wren, "c"}, {Plain, "d"}}
	in := &Input{Day: r.Intn(30), Slots: r.Intn(5), Deployments: map[string]*Deployment{},
		Advisories: map[string]*Advisory{}, Releases: map[Pkg][]Release{}}
	for _, p := range pkgs {
		seen := map[Version]bool{}
		for i := 0; i < 1+r.Intn(4); i++ {
			v := Version(r.Intn(5))
			if seen[v] {
				continue
			}
			seen[v] = true
			rel := Release{Version: v, Yanked: r.Intn(8) == 0}
			for _, q := range pkgs {
				if q != p && q.Ecosystem == p.Ecosystem && r.Intn(3) == 0 {
					var lo, hi *Version
					if r.Intn(2) == 0 {
						lo = vp(Version(r.Intn(4)))
					}
					if r.Intn(2) == 0 {
						hi = vp(Version(1 + r.Intn(5)))
					}
					rel.Requires = append(rel.Requires, req(q, lo, hi))
				}
			}
			in.Releases[p] = append(in.Releases[p], rel)
		}
	}
	for i := 0; i < 1+r.Intn(4); i++ {
		d := &Deployment{ID: fmt.Sprintf("d%d", i), Criticality: 1 + r.Intn(5),
			Frozen: r.Intn(6) == 0, Packages: map[Pkg]Version{}}
		d.Windows[r.Intn(7)], d.Windows[r.Intn(7)], d.Windows[r.Intn(7)] = true, true, true
		for _, p := range pkgs {
			if r.Intn(4) != 0 {
				d.Packages[p] = Version(r.Intn(3))
			}
		}
		in.Deployments[d.ID] = d
	}
	for i := 0; i < 1+r.Intn(5); i++ {
		lo := Version(r.Intn(3))
		hi := lo + 1 + Version(r.Intn(3))
		a := &Advisory{ID: fmt.Sprintf("A%d", i), Pkg: pkgs[r.Intn(len(pkgs))],
			Ranges: []Range{{&lo, &hi}}, Severity: r.Intn(101), Likelihood: r.Intn(1001)}
		in.Advisories[a.ID] = a
	}
	exposures(in)
	accept(in, r)
	return in
}

// bruteHolds is an independent rule-3 requirement check for one deployment.
func bruteHolds(in *Input, d *Deployment, moved map[Pkg]Version) bool {
	run := map[Pkg]Version{}
	for p, v := range d.Packages {
		run[p] = v
	}
	for p, v := range moved {
		run[p] = v
	}
	for p, v := range run {
		var rs []Requirement
		for _, rel := range in.Releases[p] {
			if rel.Version == v {
				rs = rel.Requires
				break
			}
		}
		for _, q := range rs {
			_, pm := moved[p]
			_, qm := moved[q.Pkg]
			if !pm && !qm {
				continue
			}
			w, ok := run[q.Pkg]
			if !ok || !q.Range.Contains(w) {
				return false
			}
		}
	}
	return true
}

// bruteRule4 enumerates every set of upgrades of each plannable deployment (each package it
// runs and the plan leaves alone: keep, or any newer unyanked release) and reports whether
// one is legal together with ups and closes an open exposure.
func bruteRule4(in *Input, ups []Upgrade) bool {
	if SlotsUsed(ups) >= in.Slots {
		return false
	}
	tg := targets(in)
	for id, d := range in.Deployments {
		if !d.Plannable(in.Day) {
			continue
		}
		moved := map[Pkg]Version{}
		for _, u := range ups {
			if u.DeploymentID == id {
				moved[u.Pkg] = u.Version
			}
		}
		var free []Pkg
		for p := range d.Packages {
			if _, ok := moved[p]; !ok {
				free = append(free, p)
			}
		}
		var rec func(i int, extra []Upgrade) bool
		rec = func(i int, extra []Upgrade) bool {
			if i == len(free) {
				if len(extra) == 0 || SlotsUsed(append(append([]Upgrade{}, ups...), extra...)) > in.Slots {
					return false
				}
				all := map[Pkg]Version{}
				for p, v := range moved {
					all[p] = v
				}
				for _, u := range extra {
					all[u.Pkg] = u.Version
				}
				if !bruteHolds(in, d, all) {
					return false
				}
				for _, u := range extra {
					for _, a := range in.Advisories {
						if a.Pkg == u.Pkg && a.Covers(d.Packages[u.Pkg]) && !a.Covers(u.Version) &&
							!acceptedPair(in, id, a.ID) {
							return true
						}
					}
				}
				return false
			}
			if rec(i+1, extra) {
				return true
			}
			for _, v := range newer(tg[free[i]], d.Packages[free[i]]) {
				if rec(i+1, append(extra, Upgrade{id, free[i], v})) {
					return true
				}
			}
			return false
		}
		if rec(0, nil) {
			return true
		}
	}
	return false
}

func bruteRule3(in *Input, ups []Upgrade) bool {
	byDep := map[string]map[Pkg]Version{}
	for _, u := range ups {
		if byDep[u.DeploymentID] == nil {
			byDep[u.DeploymentID] = map[Pkg]Version{}
		}
		byDep[u.DeploymentID][u.Pkg] = u.Version
	}
	for id, m := range byDep {
		if !bruteHolds(in, in.Deployments[id], m) {
			return false
		}
	}
	return true
}

// Plan and Baseline pass Check and the brute-force rules on random worlds with requirements,
// deterministically; Check agrees with brute force on cut-down and perturbed plans.
func TestRequirementWorlds(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	outcomes := map[bool]int{}
	sets := 0
	for trial := 0; trial < 4000; trial++ {
		in := reqInput(r)
		for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
			ups := f(in)
			if err := Check(in, ups); err != nil {
				t.Fatalf("trial %d %s: %v (%v)", trial, name, err, ups)
			}
			if !bruteRule3(in, ups) || bruteRule4(in, ups) {
				t.Fatalf("trial %d %s: brute force refuses %v", trial, name, ups)
			}
			if fmt.Sprint(ups) != fmt.Sprint(f(in)) {
				t.Fatalf("trial %d %s: not deterministic", trial, name)
			}
		}
		if multi(Baseline(in)) {
			sets++
		}
		ups := Baseline(in)
		if len(ups) > 0 {
			ups = append([]Upgrade{}, ups[:r.Intn(len(ups))]...)
		}
		if SlotsUsed(ups) > in.Slots {
			continue
		}
		want := bruteRule3(in, ups) && !bruteRule4(in, ups)
		outcomes[want]++
		if got := Check(in, ups) == nil; got != want {
			t.Fatalf("trial %d: Check ok=%v, brute force ok=%v on %v", trial, got, want, ups)
		}
	}
	if outcomes[true] < 100 || outcomes[false] < 100 || sets < 50 {
		t.Fatalf("weak differential: ok %d, refused %d, multi-upgrade deployments %d",
			outcomes[true], outcomes[false], sets)
	}
	t.Logf("ok %d, refused %d, baselines moving 2+ packages of a deployment %d",
		outcomes[true], outcomes[false], sets)
}

func multi(ups []Upgrade) bool {
	n := map[string]int{}
	for _, u := range ups {
		n[u.DeploymentID]++
		if n[u.DeploymentID] > 1 {
			return true
		}
	}
	return false
}

// The compiled findSet agrees with the reference search: same existence, same minimal set.
func TestCompiledSearchMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	compared, found := 0, 0
	for trial := 0; trial < 3000; trial++ {
		in := reqInput(r)
		in.Slots += 2
		s := newState(in)
		pre := Baseline(in)
		for _, u := range pre[:r.Intn(len(pre)+1)] {
			s.add(u.DeploymentID, map[Pkg]Version{u.Pkg: u.Version})
		}
		ids := make([]string, 0, len(in.Deployments))
		for id := range in.Deployments {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			for _, p := range sortedPkgs(in.Deployments[id]) {
				closers := newer(s.tg[p], in.Deployments[id].Packages[p])
				if len(closers) == 0 {
					continue
				}
				closers = closers[r.Intn(len(closers)):]
				for _, minimal := range []bool{false, true} {
					a, okA := s.findSet(id, p, closers, minimal)
					b, okB := s.findSetRef(id, p, closers, minimal)
					compared++
					if okA != okB || (minimal && setKey(a) != setKey(b)) {
						t.Fatalf("trial %d %s %v minimal=%v: compiled %v %v, reference %v %v",
							trial, id, p, minimal, a, okA, b, okB)
					}
					if okA && len(a) > 1 {
						found++
					}
				}
			}
		}
	}
	t.Logf("%d searches compared, %d with a set of 2+ upgrades", compared, found)
}

// legalOne agrees with legal on single upgrades.
func TestLegalOneMatchesLegal(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	n := 0
	for trial := 0; trial < 3000; trial++ {
		in := reqInput(r)
		s := newState(in)
		pre := Baseline(in)
		for _, u := range pre[:r.Intn(len(pre)+1)] {
			if set := (map[Pkg]Version{u.Pkg: u.Version}); s.legal(u.DeploymentID, set) {
				s.add(u.DeploymentID, set)
			}
		}
		for id, d := range in.Deployments {
			for p, run := range d.Packages {
				for v := run - 1; v <= run+5; v++ {
					a, b := s.legalOne(id, p, v), s.legal(id, map[Pkg]Version{p: v})
					if a != b {
						t.Fatalf("trial %d %s %v %d: legalOne %v, legal %v", trial, id, p, v, a, b)
					}
					if a {
						n++
					}
				}
			}
		}
	}
	t.Logf("%d legal single upgrades agreed", n)
}
