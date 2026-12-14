package policy

import (
	"math"
	"sort"
)

// Params are the policy's tunables. DefaultParams is what Plan uses.
type Params struct {
	// ExploitHorizon (days): an unflagged advisory's chance of being exploited within the
	// next h days is taken as likelihood/1000 × min(1, h/ExploitHorizon).
	ExploitHorizon float64
	// MinGap is the fewest days a deferred exposure is charged for, even on a deployment
	// that has a window every day (capacity spills over to later days).
	MinGap int
}

// DefaultParams are the measured defaults (see bench/RESULTS.md).
var DefaultParams = Params{ExploitHorizon: 30, MinGap: 5}

// Plan is the service's policy: Choose with DefaultParams.
func Plan(in *Input) []Upgrade { return Choose(in, DefaultParams) }

// gap is the number of days from day until the deployment's next window after it (1..7).
func gap(d *Deployment, day int) int {
	for g := 1; g <= 7; g++ {
		if d.Windows[(day+g)%7] {
			return g
		}
	}
	return 7
}

// deferCost is the expected loss an exposure adds while it stays open from day through
// day+g-1 (spec §11), counting the chance that an unflagged advisory gets exploited. Days up
// to acceptedUntil (stage 4: an accepted exposure weighs 0) cost nothing; pass day-1 when
// the exposure is not accepted.
func deferCost(crit int, a *Advisory, fixBy, day, g, acceptedUntil int, p Params) float64 {
	base := float64(crit) * float64(a.Severity)
	exploited := a.ExploitedDay != nil && *a.ExploitedDay <= day
	total := 0.0
	for t := day; t < day+g; t++ {
		if t <= acceptedUntil {
			continue
		}
		f := 1.0
		if exploited {
			f = 10
		} else if a.Likelihood > 0 {
			h := float64(t - day + 1)
			f = 1 + 9*float64(a.Likelihood)/1000*math.Min(1, h/p.ExploitHorizon)
		}
		if t > fixBy {
			f *= 5
		}
		total += base * f
	}
	return total
}

// band is the days from opening to fix-by for a severity (spec §9).
func band(severity int) int {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	}
	return 180
}

// option is one target version for one (deployment, package) pair and the expected loss it
// avoids before the deployment's next chance (positive is good).
type option struct {
	v   Version
	val float64
}

type pairState struct {
	dep      string
	pkg      Pkg
	opts     []option // every newer target that closes an open exposure of the pair
	best     int      // index of the highest val in opts (ties: newest)
	assigned bool
}

func (p *pairState) valAt(v Version) (float64, bool) {
	i := sort.Search(len(p.opts), func(i int) bool { return p.opts[i].v >= v })
	if i < len(p.opts) && p.opts[i].v == v {
		return p.opts[i].val, true
	}
	return 0, false
}

// group is one shared slot: a non-plain package moved to one version, on every member pair.
type group struct {
	key     slotKey
	members []*pairState
	value   float64 // the sum of the positive vals of unassigned members
	chosen  bool
}

// pairs builds the candidate pairs: each (deployment, package) on a plannable deployment
// with an open exposure that some newer target closes, valued as in stage 1 (v2).
func pairs(in *Input, p Params) []*pairState {
	tg := targets(in)
	byPkg := map[Pkg][]*Advisory{}
	for _, a := range in.Advisories {
		byPkg[a.Pkg] = append(byPkg[a.Pkg], a)
	}
	for _, as := range byPkg {
		sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
	}
	type key struct {
		dep string
		pkg Pkg
	}
	open := map[key][]Exposure{}
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil || !d.Plannable(in.Day) {
			continue
		}
		if _, ok := d.Packages[a.Pkg]; !ok {
			continue
		}
		k := key{e.DeploymentID, a.Pkg}
		open[k] = append(open[k], e)
	}
	var out []*pairState
	for k, es := range open {
		sort.Slice(es, func(i, j int) bool { return es[i].AdvisoryID < es[j].AdvisoryID })
		d := in.Deployments[k.dep]
		running := d.Packages[k.pkg]
		g := gap(d, in.Day)
		if g < p.MinGap {
			g = p.MinGap
		}
		openIDs := map[string]bool{}
		for _, e := range es {
			openIDs[e.AdvisoryID] = true
		}
		ps := &pairState{dep: k.dep, pkg: k.pkg, best: -1}
		for _, v := range newer(tg[k.pkg], running) {
			closes, val := false, 0.0
			for _, e := range es {
				a := in.Advisories[e.AdvisoryID]
				if !a.Covers(v) {
					closes = true
					until := in.Day - 1
					if e.Accepted(in.Day) {
						until = *e.AcceptedUntil
					}
					val += deferCost(d.Criticality, a, e.FixBy, in.Day, g, until, p)
				}
			}
			if !closes {
				continue
			}
			for _, a := range byPkg[k.pkg] {
				if !openIDs[a.ID] && a.Covers(v) && !a.Covers(running) {
					val -= deferCost(d.Criticality, a, in.Day+band(a.Severity), in.Day, g,
						in.Day-1, p)
				}
			}
			ps.opts = append(ps.opts, option{v, val})
			if ps.best < 0 || val >= ps.opts[ps.best].val { // ties go to the newest
				ps.best = len(ps.opts) - 1
			}
		}
		if len(ps.opts) > 0 {
			out = append(out, ps)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].dep != out[j].dep {
			return out[i].dep < out[j].dep
		}
		return out[i].pkg.Less(out[j].pkg)
	})
	return out
}

// Choose is the stage-3 plan: the stage-2 greedy proposes upgrades by expected avoided loss
// per slot (seed); each is kept when rule 3 lets it join the plan alone, or else together
// with the fewest supporting upgrades of its deployment. The starting policy's completion
// then fills what is left, which also makes a plan short of its slots satisfy rule 4.
func Choose(in *Input, p Params) []Upgrade {
	ups, _ := ChooseStats(in, p)
	return ups
}

// ChooseStats is Choose that also reports whether some set search ran out of SearchBudget
// (such a set was skipped; the plan is still legal but may close less).
func ChooseStats(in *Input, p Params) ([]Upgrade, bool) {
	s := newState(in)
	for _, u := range seed(in, p) {
		if s.has(u.DeploymentID, u.Pkg) {
			continue
		}
		set := map[Pkg]Version{u.Pkg: u.Version}
		if s.legalOne(u.DeploymentID, u.Pkg, u.Version) {
			s.add(u.DeploymentID, set)
		} else if more, ok := s.findSet(u.DeploymentID, u.Pkg, []Version{u.Version}, true); ok {
			s.add(u.DeploymentID, more)
		}
	}
	s.complete(walkList(in, s.tg))
	ups := s.ups
	sort.Slice(ups, func(i, j int) bool {
		if ups[i].DeploymentID != ups[j].DeploymentID {
			return ups[i].DeploymentID < ups[j].DeploymentID
		}
		return ups[i].Pkg.Less(ups[j].Pkg)
	})
	if ups == nil {
		ups = []Upgrade{}
	}
	return ups, s.undecided
}

// seed is the stage-2 greedy (phase 1 only): it fills the slots by expected avoided loss
// per slot, a plain pair taking a slot of its own and a shared slot (non-plain package, one
// version) being worth the sum over every pair it would close something on. Upgrades come in
// the order chosen; requirements are not considered.
func seed(in *Input, p Params) []Upgrade {
	all := pairs(in, p)
	groups := map[slotKey]*group{}
	var glist []*group
	byPair := map[*pairState][]*group{}
	for _, ps := range all {
		if !ps.pkg.Shared() {
			continue
		}
		for _, o := range ps.opts {
			k := slotKey{ps.pkg, o.v}
			g := groups[k]
			if g == nil {
				g = &group{key: k}
				groups[k] = g
				glist = append(glist, g)
			}
			g.members = append(g.members, ps)
			if o.val > 0 {
				g.value += o.val
			}
			byPair[ps] = append(byPair[ps], g)
		}
	}
	sort.Slice(glist, func(i, j int) bool {
		if glist[i].key.pkg != glist[j].key.pkg {
			return glist[i].key.pkg.Less(glist[j].key.pkg)
		}
		return glist[i].key.v < glist[j].key.v
	})
	var ups []Upgrade
	used := 0
	assign := func(ps *pairState, v Version) {
		ps.assigned = true
		ups = append(ups, Upgrade{ps.dep, ps.pkg, v})
		for _, g := range byPair[ps] {
			if val, _ := ps.valAt(g.key.v); val > 0 {
				g.value -= val
			}
		}
	}
	// Phase 1: positive value per slot, best first.
	for used < in.Slots {
		var bestPair *pairState
		var bestGroup *group
		bestVal := 0.0
		for _, ps := range all { // plain pairs, in (dep, pkg) order: first max wins ties
			if !ps.pkg.Shared() && !ps.assigned && ps.opts[ps.best].val > bestVal {
				bestPair, bestVal = ps, ps.opts[ps.best].val
			}
		}
		for _, g := range glist {
			if !g.chosen && g.value > bestVal+1e-9 {
				bestPair, bestGroup, bestVal = nil, g, g.value
			}
		}
		if bestPair == nil && bestGroup == nil {
			break
		}
		used++
		if bestPair != nil {
			assign(bestPair, bestPair.opts[bestPair.best].v)
			continue
		}
		bestGroup.chosen = true
		for _, ps := range bestGroup.members {
			if val, _ := ps.valAt(bestGroup.key.v); !ps.assigned && val > 0 {
				assign(ps, bestGroup.key.v)
			}
		}
	}
	return ups
}
