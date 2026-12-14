package policy

import "sort"

// Weight is an open exposure's weight on day d (spec §11).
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

// sortedReleases returns each package's released versions, oldest first, without repeats.
func sortedReleases(in *Input) map[string][]Version {
	out := make(map[string][]Version, len(in.Releases))
	for pkg, vs := range in.Releases {
		cp := append([]Version(nil), vs...)
		sort.Slice(cp, func(i, j int) bool { return cp[i].Less(cp[j]) })
		uniq := cp[:0]
		for i, v := range cp {
			if i == 0 || v != cp[i-1] {
				uniq = append(uniq, v)
			}
		}
		out[pkg] = uniq
	}
	return out
}

// newer returns the versions of sorted strictly newer than v (a suffix of sorted).
func newer(sorted []Version, v Version) []Version {
	i := sort.Search(len(sorted), func(i int) bool { return v.Less(sorted[i]) })
	return sorted[i:]
}

// Baseline is the starting policy of spec §14, exactly.
func Baseline(in *Input) []Upgrade {
	rel := sortedReleases(in)
	type cand struct {
		dep, adv string
		pkg      string
		w        int64
		target   Version
	}
	var cands []cand
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil || !d.Windows[in.Day%7] {
			continue
		}
		running, ok := d.Packages[a.Package]
		if !ok {
			continue
		}
		for _, v := range newer(rel[a.Package], running) {
			if !a.Covers(v) { // the oldest newer release outside every range
				cands = append(cands, cand{e.DeploymentID, e.AdvisoryID, a.Package,
					Weight(d.Criticality, a, e.FixBy, in.Day), v})
				break
			}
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
	type pair struct{ dep, pkg string }
	done := map[pair]bool{}
	ups := []Upgrade{}
	for _, c := range cands {
		if len(ups) >= in.Slots {
			break
		}
		p := pair{c.dep, c.pkg}
		if done[p] {
			continue
		}
		done[p] = true
		ups = append(ups, Upgrade{c.dep, c.pkg, c.target})
	}
	return ups
}
