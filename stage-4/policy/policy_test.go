package policy

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

func vp(x Version) *Version { return &x }

var (
	heronLibz = Pkg{Heron, "libz"}
	craneLibz = Pkg{Crane, "libz"}
	plainLibz = Pkg{Plain, "libz"}
)

func dep(id string, crit int, pkgs map[Pkg]Version) *Deployment {
	d := &Deployment{ID: id, Criticality: crit, Packages: pkgs}
	for i := range d.Windows {
		d.Windows[i] = true
	}
	return d
}

func rels(vs ...Version) []Release {
	out := make([]Release, len(vs))
	for i, v := range vs {
		out[i] = Release{Version: v}
	}
	return out
}

// exposures fills in.Exposures from rule 2.
func exposures(in *Input) {
	in.Exposures = nil
	for _, d := range in.Deployments {
		for _, a := range in.Advisories {
			if run, ok := d.Packages[a.Pkg]; ok && a.Covers(run) {
				in.Exposures = append(in.Exposures, Exposure{DeploymentID: d.ID,
					AdvisoryID: a.ID, FixBy: band(a.Severity)})
			}
		}
	}
	// In (deployment, advisory) order, not map order: accept draws from a seeded source
	// over this list, so its order must not vary between runs.
	sort.Slice(in.Exposures, func(i, j int) bool {
		x, y := in.Exposures[i], in.Exposures[j]
		if x.DeploymentID != y.DeploymentID {
			return x.DeploymentID < y.DeploymentID
		}
		return x.AdvisoryID < y.AdvisoryID
	})
}

// accept marks about a third of in.Exposures accepted (stage 4), some covering in.Day and
// some ending before it (which a service would not pass, but Accepted must ignore).
func accept(in *Input, r *rand.Rand) {
	for i := range in.Exposures {
		if r.Intn(3) == 0 {
			until := in.Day - 2 + r.Intn(40)
			in.Exposures[i].AcceptedUntil = &until
		}
	}
}

// acceptedPair reports whether in.Exposures has (dep, adv) accepted on in.Day.
func acceptedPair(in *Input, dep, adv string) bool {
	for i := range in.Exposures {
		e := &in.Exposures[i]
		if e.DeploymentID == dep && e.AdvisoryID == adv && e.Accepted(in.Day) {
			return true
		}
	}
	return false
}

// The stage-2 spec's example: heron libz to 2.0 on d1-d3 is one slot, to 2.1 on d4 a second,
// crane libz to 2.0 a third; plain upgrades take one each.
func TestSlotsUsed(t *testing.T) {
	ups := []Upgrade{{"d1", heronLibz, 20}, {"d2", heronLibz, 20}, {"d3", heronLibz, 20},
		{"d4", heronLibz, 21}, {"d5", craneLibz, 20}}
	if n := SlotsUsed(ups); n != 3 {
		t.Fatalf("got %d slots", n)
	}
	ups = append(ups, Upgrade{"d1", plainLibz, 5}, Upgrade{"d2", plainLibz, 5})
	if n := SlotsUsed(ups); n != 5 {
		t.Fatalf("got %d slots with two plain", n)
	}
}

// Three deployments run heron libz rank 1, exposed to A1 [1,3); releases 1, 3, 4. One slot.
func shared() *Input {
	in := &Input{Day: 0, Slots: 1, Deployments: map[string]*Deployment{},
		Advisories: map[string]*Advisory{"A1": {ID: "A1", Pkg: heronLibz,
			Ranges: []Range{{vp(1), vp(3)}}, Severity: 75, Likelihood: 100}},
		Releases: map[Pkg][]Release{heronLibz: rels(4, 1, 3)}}
	for _, id := range []string{"d1", "d2", "d3"} {
		in.Deployments[id] = dep(id, 3, map[Pkg]Version{heronLibz: 1})
	}
	exposures(in)
	return in
}

func TestSharedSlot(t *testing.T) {
	in := shared()
	for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
		ups := f(in)
		if len(ups) != 3 || SlotsUsed(ups) != 1 {
			t.Errorf("%s: %v", name, ups)
		}
		for _, u := range ups {
			if u.Version != 3 {
				t.Errorf("%s: %v (want the oldest closer, 3)", name, u)
			}
		}
		if err := Check(in, ups); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Under the baseline the walk goes on: a full plan still takes an upgrade that shares a
	// slot, even when its oldest closer would need a new one.
	in.Releases[heronLibz] = rels(1, 2, 3, 4)
	in.Advisories["A2"] = &Advisory{ID: "A2", Pkg: heronLibz, Ranges: []Range{{vp(1), vp(2)}},
		Severity: 95, Likelihood: 0}
	exposures(in)
	ups := Baseline(in)
	// A2 (weight 285) comes first: d1 to 2 (oldest outside [1,2)) takes the slot; then d2, d3
	// to 2 share it. A1's exposures are not closed by 2 but already have their pair taken.
	if len(ups) != 3 || SlotsUsed(ups) != 1 || ups[0].Version != 2 {
		t.Errorf("baseline: %v", ups)
	}
	if err := Check(in, ups); err != nil {
		t.Error(err)
	}
}

func TestBaselinePassesOver(t *testing.T) {
	// slots 1; d1 plain exposure (high weight) takes the slot; d2 heron then has no shared
	// slot to join and is passed over; d3 heron likewise; the plan is full.
	in := &Input{Day: 0, Slots: 1, Deployments: map[string]*Deployment{
		"d1": dep("d1", 5, map[Pkg]Version{plainLibz: 1}),
		"d2": dep("d2", 1, map[Pkg]Version{heronLibz: 1}),
	}, Advisories: map[string]*Advisory{
		"A1": {ID: "A1", Pkg: plainLibz, Ranges: []Range{{nil, vp(2)}}, Severity: 90},
		"A2": {ID: "A2", Pkg: heronLibz, Ranges: []Range{{nil, vp(2)}}, Severity: 90},
	}, Releases: map[Pkg][]Release{plainLibz: rels(1, 2), heronLibz: rels(1, 2)}}
	exposures(in)
	ups := Baseline(in)
	if len(ups) != 1 || ups[0].DeploymentID != "d1" {
		t.Fatalf("%v", ups)
	}
	if err := Check(in, ups); err != nil {
		t.Fatal(err)
	}
}

func TestFrozenAndYanked(t *testing.T) {
	in := shared()
	in.Slots = 5
	in.Deployments["d2"].Frozen = true
	in.Releases[heronLibz] = []Release{{Version: 1}, {Version: 3, Yanked: true}, {Version: 4}}
	for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
		ups := f(in)
		if len(ups) != 2 {
			t.Errorf("%s: %v", name, ups)
		}
		for _, u := range ups {
			if u.DeploymentID == "d2" || u.Version != 4 {
				t.Errorf("%s: %v", name, u)
			}
		}
		if err := Check(in, ups); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if Check(in, []Upgrade{{"d1", heronLibz, 3}, {"d3", heronLibz, 4}}) == nil {
		t.Error("an upgrade to a yanked release passed")
	}
	if Check(in, []Upgrade{{"d1", heronLibz, 4}, {"d2", heronLibz, 4}, {"d3", heronLibz, 4}}) == nil {
		t.Error("an upgrade of a frozen deployment passed")
	}
	if Check(in, []Upgrade{{"d1", heronLibz, 4}}) == nil {
		t.Error("a short plan leaving d3 closable passed rule 4")
	}
	if Check(in, nil) == nil {
		t.Error("an empty plan passed rule 4")
	}
	in.Slots = 0
	if Check(in, nil) != nil || len(Plan(in)) != 0 || len(Baseline(in)) != 0 {
		t.Error("zero slots")
	}
}

func TestCheckSlots(t *testing.T) {
	in := &Input{Day: 0, Slots: 1, Deployments: map[string]*Deployment{
		"d1": dep("d1", 3, map[Pkg]Version{plainLibz: 1}),
		"d2": dep("d2", 3, map[Pkg]Version{plainLibz: 1}),
	}, Advisories: map[string]*Advisory{
		"A1": {ID: "A1", Pkg: plainLibz, Ranges: []Range{{nil, vp(2)}}, Severity: 50},
	}, Releases: map[Pkg][]Release{plainLibz: rels(1, 2)}}
	exposures(in)
	if Check(in, []Upgrade{{"d1", plainLibz, 2}, {"d2", plainLibz, 2}}) == nil {
		t.Error("two plain upgrades in one slot passed")
	}
	if Check(in, []Upgrade{{"d1", plainLibz, 2}}) != nil {
		t.Error("a full one-slot plan failed")
	}
	if Check(in, []Upgrade{{"d1", plainLibz, 2}, {"d1", plainLibz, 2}}) == nil {
		t.Error("a doubled upgrade passed")
	}
}

// Shared slots are worth more than one deployment: with one slot, upgrading five
// low-criticality heron deployments together beats one high-criticality plain one.
func TestPlanPrefersBigGroup(t *testing.T) {
	in := &Input{Day: 0, Slots: 1, Deployments: map[string]*Deployment{
		"p": dep("p", 5, map[Pkg]Version{plainLibz: 1})},
		Advisories: map[string]*Advisory{
			"A1": {ID: "A1", Pkg: plainLibz, Ranges: []Range{{nil, vp(2)}}, Severity: 50},
			"A2": {ID: "A2", Pkg: heronLibz, Ranges: []Range{{nil, vp(2)}}, Severity: 50}},
		Releases: map[Pkg][]Release{plainLibz: rels(1, 2), heronLibz: rels(1, 2)}}
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("h%d", i)
		in.Deployments[id] = dep(id, 2, map[Pkg]Version{heronLibz: 1})
	}
	exposures(in)
	ups := Plan(in)
	if len(ups) != 5 || ups[0].Pkg != heronLibz {
		t.Fatalf("%v", ups)
	}
	if err := Check(in, ups); err != nil {
		t.Fatal(err)
	}
}

func randomInput(r *rand.Rand) *Input {
	in := &Input{Day: r.Intn(30), Slots: r.Intn(8), Deployments: map[string]*Deployment{},
		Advisories: map[string]*Advisory{}, Releases: map[Pkg][]Release{}}
	pkgs := []Pkg{{Plain, "a"}, {Wren, "a"}, {Heron, "b"}, {Crane, "c"}, {Plain, "c"}}
	for _, p := range pkgs {
		for i := 0; i < 1+r.Intn(6); i++ {
			in.Releases[p] = append(in.Releases[p], Release{Version: Version(r.Intn(8)), Yanked: r.Intn(6) == 0})
		}
	}
	for i := 0; i < 1+r.Intn(8); i++ {
		d := &Deployment{ID: fmt.Sprintf("d%d", i), Criticality: 1 + r.Intn(5),
			Frozen: r.Intn(5) == 0, Packages: map[Pkg]Version{}}
		d.Windows[r.Intn(7)], d.Windows[r.Intn(7)] = true, true
		for _, p := range pkgs {
			if r.Intn(2) == 0 {
				rs := in.Releases[p]
				d.Packages[p] = rs[r.Intn(len(rs))].Version
			}
		}
		in.Deployments[d.ID] = d
	}
	for i := 0; i < r.Intn(8); i++ {
		lo := Version(r.Intn(5))
		hi := lo + 1 + Version(r.Intn(3))
		a := &Advisory{ID: fmt.Sprintf("A%d", i), Pkg: pkgs[r.Intn(len(pkgs))],
			Ranges: []Range{{&lo, &hi}}, Severity: r.Intn(101), Likelihood: r.Intn(1001)}
		if r.Intn(3) == 0 {
			a.Ranges = append(a.Ranges, Range{vp(hi + 2), nil})
		}
		if r.Intn(4) == 0 {
			day := r.Intn(30)
			a.ExploitedDay = &day
		}
		in.Advisories[a.ID] = a
	}
	exposures(in)
	accept(in, r)
	return in
}

// random worlds: Plan and Baseline always pass Check, and are deterministic.
func TestRandomWorlds(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for trial := 0; trial < 3000; trial++ {
		in := randomInput(r)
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

// Check's rule 4 against brute force: a plan with a free slot fails exactly when some single
// legal further upgrade closes an open exposure.
func TestCheckRule4BruteForce(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for trial := 0; trial < 2000; trial++ {
		in := randomInput(r)
		ups := Baseline(in)
		if len(ups) > 0 && r.Intn(2) == 0 {
			ups = ups[:r.Intn(len(ups))] // drop some
		}
		if SlotsUsed(ups) >= in.Slots {
			continue
		}
		tg := targets(in)
		done := map[string]bool{}
		for _, u := range ups {
			done[u.DeploymentID+"|"+u.Pkg.Ecosystem+"|"+u.Pkg.Name] = true
		}
		closable := false
		for _, e := range in.Exposures {
			d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
			if !d.Plannable(in.Day) || done[d.ID+"|"+a.Pkg.Ecosystem+"|"+a.Pkg.Name] ||
				e.Accepted(in.Day) {
				continue
			}
			for _, v := range tg[a.Pkg] {
				if v > d.Packages[a.Pkg] && !a.Covers(v) {
					closable = true
				}
			}
		}
		if got := Check(in, ups) != nil; got != closable {
			t.Fatalf("trial %d: check says violation=%v, brute force %v", trial, got, closable)
		}
	}
}

// Stage 4: an exposure accepted on the plan's day is left off the starting policy's list and
// does not count for rule 4; one whose acceptance ended does.
func TestAcceptedLeftOff(t *testing.T) {
	in := &Input{Day: 10, Slots: 2, Deployments: map[string]*Deployment{
		"d1": dep("d1", 3, map[Pkg]Version{plainLibz: 1}),
		"d2": dep("d2", 3, map[Pkg]Version{plainLibz: 1})},
		Advisories: map[string]*Advisory{"A1": {ID: "A1", Pkg: plainLibz,
			Ranges: []Range{{vp(1), vp(3)}}, Severity: 30}},
		Releases: map[Pkg][]Release{plainLibz: rels(1, 3)}}
	exposures(in)
	for i := range in.Exposures {
		if in.Exposures[i].DeploymentID == "d1" {
			until := 30
			in.Exposures[i].AcceptedUntil = &until
		}
	}
	for name, f := range map[string]func(*Input) []Upgrade{"plan": Plan, "baseline": Baseline} {
		ups := f(in)
		if fmt.Sprint(ups) != fmt.Sprint([]Upgrade{{"d2", plainLibz, 3}}) {
			t.Errorf("%s: %v", name, ups)
		}
		if err := Check(in, ups); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Check(in, []Upgrade{}); err == nil {
		t.Error("Check accepted an empty plan while d2's exposure could close")
	}
	in.Day = 31 // the acceptance ended on day 30
	if ups := Baseline(in); len(ups) != 2 {
		t.Errorf("after the acceptance: %v", ups)
	}
	if err := Check(in, []Upgrade{{"d2", plainLibz, 3}}); err == nil {
		t.Error("Check ignored an exposure whose acceptance ended")
	}
}

// Plan values an accepted exposure only for the days after its acceptance: with one slot, an
// exposure accepted through the next window loses to an unaccepted one of lower severity.
func TestPlanDiscountsAccepted(t *testing.T) {
	other := Pkg{Plain, "other"}
	in := &Input{Day: 10, Slots: 1, Deployments: map[string]*Deployment{
		"d1": dep("d1", 5, map[Pkg]Version{plainLibz: 1, other: 1})},
		Advisories: map[string]*Advisory{
			"A1": {ID: "A1", Pkg: plainLibz, Ranges: []Range{{vp(1), vp(3)}}, Severity: 95},
			"A2": {ID: "A2", Pkg: other, Ranges: []Range{{vp(1), vp(3)}}, Severity: 20}},
		Releases: map[Pkg][]Release{plainLibz: rels(1, 3), other: rels(1, 3)}}
	exposures(in)
	if ups := Plan(in); len(ups) != 1 || ups[0].Pkg != plainLibz {
		t.Fatalf("unaccepted: %v", ups)
	}
	for i := range in.Exposures {
		if in.Exposures[i].AdvisoryID == "A1" {
			until := 40
			in.Exposures[i].AcceptedUntil = &until
		}
	}
	if ups := Plan(in); len(ups) != 1 || ups[0].Pkg != other {
		t.Fatalf("accepted: %v", ups)
	}
}
