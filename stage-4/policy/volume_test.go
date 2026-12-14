package policy

import (
	"fmt"
	"math/rand"
	"os"
	"sort"
	"testing"
	"time"
)

// volumeInput mirrors the Verifier's full-volume plan stress (verification/test_volume3.py
// load3): 300 deployments, 100 packages (25 per ecosystem) of 30 versions each, every release
// requiring 0-10 other packages of its ecosystem with random ranges, 600 advisories, each
// deployment running 30 packages at one of the 20 oldest versions.
func volumeInput(seed int64, day, slots int) *Input {
	r := rand.New(rand.NewSource(seed))
	ecos := []string{Plain, Wren, Heron, Crane}
	var pkgs []Pkg
	for i := 0; i < 100; i++ {
		pkgs = append(pkgs, Pkg{ecos[i%4], fmt.Sprintf("pkg-%02d", i)})
	}
	in := &Input{Day: day, Slots: slots, Deployments: map[string]*Deployment{},
		Advisories: map[string]*Advisory{}, Releases: map[Pkg][]Release{}}
	const nver = 30
	for _, p := range pkgs {
		var others []Pkg
		for _, q := range pkgs {
			if q.Ecosystem == p.Ecosystem && q != p {
				others = append(others, q)
			}
		}
		for v := 0; v < nver; v++ {
			rel := Release{Version: Version(v)}
			r.Shuffle(len(others), func(i, j int) { others[i], others[j] = others[j], others[i] })
			for _, q := range others[:r.Intn(11)] {
				lo := r.Intn(nver)
				hi := lo + 1 + r.Intn(nver-lo)
				var rg Range
				if r.Float64() < .6 {
					rg.Introduced = vp(Version(lo))
				}
				if hi < nver && r.Float64() < .6 {
					rg.Fixed = vp(Version(hi))
				}
				rel.Requires = append(rel.Requires, Requirement{q, rg})
			}
			in.Releases[p] = append(in.Releases[p], rel)
		}
	}
	for i := 0; i < 600; i++ {
		p := pkgs[r.Intn(len(pkgs))]
		lo := r.Intn(nver - 1)
		hi := lo + 1 + r.Intn(nver-1-lo)
		a := &Advisory{ID: fmt.Sprintf("ADV-%04d", i), Pkg: p, Severity: r.Intn(101),
			Likelihood: r.Intn(1001), Ranges: []Range{{vp(Version(lo)), vp(Version(hi))}}}
		in.Advisories[a.ID] = a
	}
	for i := 0; i < 300; i++ {
		d := &Deployment{ID: fmt.Sprintf("dep%03d", i), Criticality: 1 + i%5,
			Packages: map[Pkg]Version{}}
		for _, w := range r.Perm(7)[:1+r.Intn(7)] {
			d.Windows[w] = true
		}
		for _, j := range r.Perm(len(pkgs))[:30] {
			d.Packages[pkgs[j]] = Version(r.Intn(20))
		}
		in.Deployments[d.ID] = d
	}
	exposures(in)
	return in
}

// TestVolumeTiming times Plan, Check and Baseline at full volume. Opt in with
// POLICY_VOLUME=1 (it takes seconds); POLICY_VOLUME_DAYS sets the days (default 7).
func TestVolumeTiming(t *testing.T) {
	if os.Getenv("POLICY_VOLUME") == "" {
		t.Skip("set POLICY_VOLUME=1")
	}
	days := 7
	if s := os.Getenv("POLICY_VOLUME_DAYS"); s != "" {
		fmt.Sscan(s, &days)
	}
	var plan, check, base []time.Duration
	for day := 1; day <= days; day++ {
		in := volumeInput(21, day, 40)
		t0 := time.Now()
		ups, cut := ChooseStats(in, DefaultParams)
		t1 := time.Now()
		err := Check(in, ups)
		t2 := time.Now()
		bups, bcut := BaselineStats(in)
		t3 := time.Now()
		berr := Check(in, bups)
		plan, check, base = append(plan, t1.Sub(t0)), append(check, t2.Sub(t1)), append(base, t3.Sub(t2))
		t.Logf("day %d: plan %v (%d ups, %d slots, cut %v, check %v: %v) baseline %v (%d ups, cut %v, check: %v)",
			day, t1.Sub(t0).Round(time.Millisecond), len(ups), SlotsUsed(ups), cut,
			t2.Sub(t1).Round(time.Millisecond), err, t3.Sub(t2).Round(time.Millisecond),
			len(bups), bcut, berr)
	}
	mx := func(ds []time.Duration) time.Duration {
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[len(ds)-1].Round(time.Millisecond)
	}
	t.Logf("max: plan %v, check %v, baseline %v", mx(plan), mx(check), mx(base))
}
