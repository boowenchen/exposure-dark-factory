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

// entry is one exposure on the starting policy's list.
type entry struct {
	dep, adv string
	pkg      Pkg
	w        int64
	closers  []Version // newer targets outside every range of the advisory, oldest first
}

// walkList is the list of §14 with the stage-2 changes: each open exposure on a deployment
// whose windows include the day and that is not frozen, which some released, unyanked
// version newer than the running one would close, and (stage 4) that is not accepted on the
// day; by weight on the day, highest first, then
// deployment_id, then advisory_id.
func walkList(in *Input, tg map[Pkg][]Version) []entry {
	var list []entry
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil || !d.Plannable(in.Day) || e.Accepted(in.Day) {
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
			list = append(list, entry{e.DeploymentID, e.AdvisoryID, a.Pkg,
				Weight(d.Criticality, a, e.FixBy, in.Day), closers})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].w != list[j].w {
			return list[i].w > list[j].w
		}
		if list[i].dep != list[j].dep {
			return list[i].dep < list[j].dep
		}
		return list[i].adv < list[j].adv
	})
	return list
}

// complete runs the stage-3 starting policy from the plan s already holds: walk the list,
// adding to each exposure whose (deployment, package) has no upgrade yet the oldest closer
// rule 3 lets join the plan alone; after a walk that added something, walk again. After a
// walk that added nothing, add the fewest-upgrade rule-3-legal set (ties: setLess) for the
// first exposure on the list that such a set closes, and walk again. Stop when there is
// none. When it stops with a slot free, no set of one deployment closes an open exposure
// (rule 4), unless a search ran out of budget (s.undecided).
//
// Failed tries are remembered with a stamp of what could change their outcome: a single
// upgrade only becomes legal when its deployment's moves change or a shared slot of its
// package appears (slots used only grow); a set only when the deployment's moves change or a
// shared slot of one of its packages appears.
func (s *pstate) complete(list []entry) {
	type stamp struct{ moves, shared int }
	walkFail := make([]stamp, len(list))
	setFail := make([]stamp, len(list))
	for i := range list {
		walkFail[i], setFail[i] = stamp{-1, -1}, stamp{-1, -1}
	}
	for {
		for added := true; added; {
			added = false
			for i, c := range list {
				if s.has(c.dep, c.pkg) {
					continue
				}
				st := stamp{len(s.moved[c.dep]), s.sharedCount[c.pkg]}
				if walkFail[i] == st {
					continue
				}
				ok := false
				for _, v := range c.closers {
					if s.legalOne(c.dep, c.pkg, v) {
						s.add(c.dep, map[Pkg]Version{c.pkg: v})
						added, ok = true, true
						break
					}
				}
				if !ok {
					walkFail[i] = st
				}
			}
		}
		found := false
		for i, c := range list {
			if s.has(c.dep, c.pkg) {
				continue
			}
			st := stamp{len(s.moved[c.dep]), s.depShared(c.dep)}
			if setFail[i] == st {
				continue
			}
			if set, ok := s.findSet(c.dep, c.pkg, c.closers, true); ok {
				s.add(c.dep, set)
				found = true
				break
			}
			setFail[i] = st
		}
		if !found {
			return
		}
	}
}

// Baseline is the stage-4 starting policy: the stage-3 one exactly (see complete), with
// every open exposure accepted on the plan's day left off the list; on top of the stage-2
// one: packages in their ecosystems, slots counted as in "Plans", frozen deployments and
// yanked releases left out. Upgrades come in the order they were added; a set's upgrades in
// package order.
func Baseline(in *Input) []Upgrade {
	ups, _ := BaselineStats(in)
	return ups
}

// BaselineStats is Baseline that also reports whether some set search ran out of
// SearchBudget.
func BaselineStats(in *Input) ([]Upgrade, bool) {
	s := newState(in)
	s.complete(walkList(in, s.tg))
	if s.ups == nil {
		return []Upgrade{}, s.undecided
	}
	return s.ups, s.undecided
}
