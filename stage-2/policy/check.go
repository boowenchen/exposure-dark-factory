package policy

import (
	"fmt"
	"sort"
)

// Check holds ups to rules 3 and 4 as stage 2 states them (slots counted as in "Plans",
// frozen deployments and yanked releases excluded). It recomputes the open exposures from
// what each deployment runs and the advisories (rule 2) rather than trusting in.Exposures,
// and also refuses an in.Exposures entry that rule 2 does not support.
func Check(in *Input, ups []Upgrade) error {
	if used := SlotsUsed(ups); used > in.Slots {
		return fmt.Errorf("%d upgrades take %d slots of %d", len(ups), used, in.Slots)
	}
	tg := targets(in)
	type pair struct {
		dep string
		pkg Pkg
	}
	done := map[pair]bool{}
	for _, u := range ups {
		d := in.Deployments[u.DeploymentID]
		if d == nil {
			return fmt.Errorf("unknown deployment %q", u.DeploymentID)
		}
		if !d.Windows[in.Day%7] {
			return fmt.Errorf("%s outside its windows on day %d", u.DeploymentID, in.Day)
		}
		if d.Frozen {
			return fmt.Errorf("%s is frozen on day %d", u.DeploymentID, in.Day)
		}
		running, ok := d.Packages[u.Pkg]
		if !ok {
			return fmt.Errorf("%s does not run %v", u.DeploymentID, u.Pkg)
		}
		if u.Version <= running {
			return fmt.Errorf("%s %v: rank %d is not newer than %d", u.DeploymentID, u.Pkg,
				u.Version, running)
		}
		vs := tg[u.Pkg]
		i := sort.Search(len(vs), func(i int) bool { return vs[i] >= u.Version })
		if i == len(vs) || vs[i] != u.Version {
			return fmt.Errorf("%v rank %d is not released or is yanked", u.Pkg, u.Version)
		}
		p := pair{u.DeploymentID, u.Pkg}
		if done[p] {
			return fmt.Errorf("%s %v upgraded twice", u.DeploymentID, u.Pkg)
		}
		done[p] = true
	}
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil {
			return fmt.Errorf("exposure %s/%s names an unknown id", e.DeploymentID, e.AdvisoryID)
		}
		if v, ok := d.Packages[a.Pkg]; !ok || !a.Covers(v) {
			return fmt.Errorf("exposure %s/%s does not hold", e.DeploymentID, e.AdvisoryID)
		}
	}
	if SlotsUsed(ups) >= in.Slots {
		return nil
	}
	// Rule 4: with a slot free, any single further upgrade is allowed by rule 3, so no open
	// exposure on a plannable deployment, on a package the plan leaves alone, may have a
	// newer target outside its advisory's ranges.
	byPkg := map[Pkg][]*Advisory{}
	for _, a := range in.Advisories {
		byPkg[a.Pkg] = append(byPkg[a.Pkg], a)
	}
	for id, d := range in.Deployments {
		if !d.Plannable(in.Day) {
			continue
		}
		for pkg, running := range d.Packages {
			if done[pair{id, pkg}] {
				continue
			}
			for _, a := range byPkg[pkg] {
				if !a.Covers(running) {
					continue
				}
				for _, v := range newer(tg[pkg], running) {
					if !a.Covers(v) {
						return fmt.Errorf("%d of %d slots used while %s %v rank %d would close %s",
							SlotsUsed(ups), in.Slots, id, pkg, v, a.ID)
					}
				}
			}
		}
	}
	return nil
}
