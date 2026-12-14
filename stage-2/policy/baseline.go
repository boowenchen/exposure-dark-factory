package policy

import "sort"

// Weight is an open exposure's weight on day d (stage-1 spec §11).
func Weight(criticality int, a *Advisory, fixBy, d int) int64 {
	w := int64(criticality) * int64(a.Severity)
	if a.ExploitedDay != nil && *a.ExploitedDay <= d {
		w *= 10
	}
	if d > fixBy {
		w *= 5
	}
	return w
}

// targets returns each package's released versions that are not yanked, oldest first,
// without repeats: the versions rule 3 lets a plan move to.
func targets(in *Input) map[Pkg][]Version {
	out := make(map[Pkg][]Version, len(in.Releases))
	for pkg, rs := range in.Releases {
		yanked := map[Version]bool{}
		for _, r := range rs {
			if r.Yanked {
				yanked[r.Version] = true
			}
		}
		var vs []Version
		for _, r := range rs {
			if !yanked[r.Version] {
				vs = append(vs, r.Version)
			}
		}
		sort.Slice(vs, func(i, j int) bool { return vs[i] < vs[j] })
		uniq := vs[:0]
		for i, v := range vs {
			if i == 0 || v != vs[i-1] {
				uniq = append(uniq, v)
			}
		}
		out[pkg] = uniq
	}
	return out
}

// newer returns the versions of sorted strictly newer than v (a suffix of sorted).
func newer(sorted []Version, v Version) []Version {
	i := sort.Search(len(sorted), func(i int) bool { return sorted[i] > v })
	return sorted[i:]
}

// Baseline is the stage-2 starting policy, exactly: stage-1 §14 with packages in their
// ecosystems, slots counted as in "Plans", frozen deployments and yanked releases left out,
// each upgrade to the oldest version that closes the exposure within slots, an exposure no
// such version closes passed over, and the walk going on to the end of the list.
func Baseline(in *Input) []Upgrade {
	tg := targets(in)
	type cand struct {
		dep, adv string
		pkg      Pkg
		w        int64
		closers  []Version // newer targets outside every range, oldest first
	}
	var cands []cand
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil || !d.Plannable(in.Day) {
			continue
		}
		running, ok := d.Packages[a.Pkg]
		if !ok {
			continue
		}
		var closers []Version
		for _, v := range newer(tg[a.Pkg], running) {
			if !a.Covers(v) {
				closers = append(closers, v)
			}
		}
		if len(closers) > 0 {
			cands = append(cands, cand{e.DeploymentID, e.AdvisoryID, a.Pkg,
				Weight(d.Criticality, a, e.FixBy, in.Day), closers})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].w != cands[j].w {
			return cands[i].w > cands[j].w
		}
		if cands[i].dep != cands[j].dep {
			return cands[i].dep < cands[j].dep
		}
		return cands[i].adv < cands[j].adv
	})
	type pair struct {
		dep string
		pkg Pkg
	}
	done := map[pair]bool{}
	slots := map[slotKey]bool{}
	used := 0
	ups := []Upgrade{}
	for _, c := range cands {
		p := pair{c.dep, c.pkg}
		if done[p] {
			continue
		}
		for _, v := range c.closers {
			shares := c.pkg.Shared() && slots[slotKey{c.pkg, v}]
			if !shares && used >= in.Slots {
				continue
			}
			if !shares {
				used++
				if c.pkg.Shared() {
					slots[slotKey{c.pkg, v}] = true
				}
			}
			done[p] = true
			ups = append(ups, Upgrade{c.dep, c.pkg, v})
			break
		}
	}
	return ups
}
