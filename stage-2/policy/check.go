package policy

import (
	"fmt"
	"sort"
)

// Check holds ups to rules 3 and 4 of spec §1 for in. It recomputes the open exposures from
// what each deployment runs and the advisories (rule 2) rather than trusting in.Exposures,
// and also refuses an in.Exposures entry that rule 2 does not support.
func Check(in *Input, ups []Upgrade) error {
	if len(ups) > in.Slots {
		return fmt.Errorf("%d upgrades for %d slots", len(ups), in.Slots)
	}
	rel := sortedReleases(in)
	type pair struct{ dep, pkg string }
	done := map[pair]bool{}
	for _, u := range ups {
		d := in.Deployments[u.DeploymentID]
		if d == nil {
			return fmt.Errorf("unknown deployment %q", u.DeploymentID)
		}
		if !d.Windows[in.Day%7] {
			return fmt.Errorf("%s outside its windows on day %d", u.DeploymentID, in.Day)
		}
		running, ok := d.Packages[u.Package]
		if !ok {
			return fmt.Errorf("%s does not run %s", u.DeploymentID, u.Package)
		}
		if !running.Less(u.Version) {
			return fmt.Errorf("%s %s: %s is not newer than %s", u.DeploymentID, u.Package,
				u.Version, running)
		}
		vs := rel[u.Package]
		i := sort.Search(len(vs), func(i int) bool { return !vs[i].Less(u.Version) })
		if i == len(vs) || vs[i] != u.Version {
			return fmt.Errorf("%s %s is not released", u.Package, u.Version)
		}
		p := pair{u.DeploymentID, u.Package}
		if done[p] {
			return fmt.Errorf("%s %s upgraded twice", u.DeploymentID, u.Package)
		}
		done[p] = true
	}
	// in.Exposures must be exposures rule 2 supports.
	for _, e := range in.Exposures {
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil {
			return fmt.Errorf("exposure %s/%s names an unknown id", e.DeploymentID, e.AdvisoryID)
		}
		if v, ok := d.Packages[a.Package]; !ok || !a.Covers(v) {
			return fmt.Errorf("exposure %s/%s does not hold", e.DeploymentID, e.AdvisoryID)
		}
	}
	if len(ups) == in.Slots {
		return nil
	}
	// Rule 4: no open exposure on a windowed deployment, on a package the plan leaves alone,
	// that some released newer version would close.
	byPkg := map[string][]*Advisory{}
	for _, a := range in.Advisories {
		byPkg[a.Package] = append(byPkg[a.Package], a)
	}
	for id, d := range in.Deployments {
		if !d.Windows[in.Day%7] {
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
				for _, v := range newer(rel[pkg], running) {
					if !a.Covers(v) {
						return fmt.Errorf("%d of %d slots used while %s %s %s would close %s",
							len(ups), in.Slots, id, pkg, v, a.ID)
					}
				}
			}
		}
	}
	return nil
}
