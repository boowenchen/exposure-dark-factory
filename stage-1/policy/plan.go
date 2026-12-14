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
// day+g-1 (spec §11), counting the chance that an unflagged advisory gets exploited.
func deferCost(crit int, a *Advisory, fixBy, day, g int, p Params) float64 {
	base := float64(crit) * float64(a.Severity)
	exploited := a.ExploitedDay != nil && *a.ExploitedDay <= day
	total := 0.0
	for t := day; t < day+g; t++ {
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

type choice struct {
	up    Upgrade
	value float64
}

// Choose ranks each (deployment, package) on a windowed deployment by the expected loss its
// best upgrade avoids before the deployment's next window, and fills the slots in that
// order. Every pair with an open exposure that some release closes is a candidate, so a plan
// that ends short of its slots has taken every such pair (rule 4).
func Choose(in *Input, p Params) []Upgrade {
	rel := sortedReleases(in)
	byPkg := map[string][]*Advisory{}
	for _, a := range in.Advisories {
		byPkg[a.Package] = append(byPkg[a.Package], a)
	}
	for _, as := range byPkg {
		sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
	}
	type pair struct{ dep, pkg string }
	open := map[pair][]Exposure{}
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil || !d.Windows[in.Day%7] {
			continue
		}
		if _, ok := d.Packages[a.Package]; !ok {
			continue
		}
		k := pair{e.DeploymentID, a.Package}
		open[k] = append(open[k], e)
	}
	var cands []choice
	for k, es := range open {
		// the same answer whatever order the service lists exposures in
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
		best, bestVal, found := Version{}, math.Inf(-1), false
		for _, v := range newer(rel[k.pkg], running) {
			closes, val := false, 0.0
			for _, e := range es {
				a := in.Advisories[e.AdvisoryID]
				if !a.Covers(v) {
					closes = true
					val += deferCost(d.Criticality, a, e.FixBy, in.Day, g, p)
				}
			}
			if !closes {
				continue
			}
			for _, a := range byPkg[k.pkg] {
				if !openIDs[a.ID] && a.Covers(v) && !a.Covers(running) {
					val -= deferCost(d.Criticality, a, in.Day+band(a.Severity), in.Day, g, p)
				}
			}
			if val >= bestVal { // versions ascend: ties go to the newest
				best, bestVal, found = v, val, true
			}
		}
		if found {
			cands = append(cands, choice{Upgrade{k.dep, k.pkg, best}, bestVal})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].value != cands[j].value {
			return cands[i].value > cands[j].value
		}
		if cands[i].up.DeploymentID != cands[j].up.DeploymentID {
			return cands[i].up.DeploymentID < cands[j].up.DeploymentID
		}
		return cands[i].up.Package < cands[j].up.Package
	})
	ups := make([]Upgrade, 0, in.Slots)
	for _, c := range cands {
		if len(ups) >= in.Slots {
			break
		}
		ups = append(ups, c.up)
	}
	return ups
}
