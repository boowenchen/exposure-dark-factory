package policy

import (
	"errors"
	"fmt"
	"sort"
)

// ErrUndecided is wrapped by Check's error when a rule-4 search was cut by a search limit:
// no violation was found, but rule 4 could not be confirmed either. The plan already passed
// every other check. A service keeps such a plan rather than replacing it with Baseline,
// whose own searches face the same limits.
var ErrUndecided = errors.New("rule 4 undecided: search limit reached")

// Check holds ups to rules 3 and 4 as stage 3 states them (requirements hold after each
// deployment's upgrades are carried out together; rule 4 over sets of one deployment's
// upgrades) (slots counted as in "Plans",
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
	type exp struct{ dep, adv string }
	accepted := map[exp]bool{}
	for _, e := range in.Exposures {
		if e.Accepted(in.Day) {
			accepted[exp{e.DeploymentID, e.AdvisoryID}] = true
		}
		d, a := in.Deployments[e.DeploymentID], in.Advisories[e.AdvisoryID]
		if d == nil || a == nil {
			return fmt.Errorf("exposure %s/%s names an unknown id", e.DeploymentID, e.AdvisoryID)
		}
		if v, ok := d.Packages[a.Pkg]; !ok || !a.Covers(v) {
			return fmt.Errorf("exposure %s/%s does not hold", e.DeploymentID, e.AdvisoryID)
		}
	}
	st := newState(in)
	for _, u := range ups {
		if st.moved[u.DeploymentID] == nil {
			st.moved[u.DeploymentID] = map[Pkg]Version{}
		}
		st.moved[u.DeploymentID][u.Pkg] = u.Version
		if u.Pkg.Shared() {
			st.shared[slotKey{u.Pkg, u.Version}] = true
		}
	}
	st.used = SlotsUsed(ups)
	ids := make([]string, 0, len(in.Deployments))
	for id := range in.Deployments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if len(st.moved[id]) == 0 {
			continue
		}
		d := in.Deployments[id]
		if b, bad := st.ri.broken(d, st.depPkgs(id), st.moved[id]); bad {
			return fmt.Errorf("%s: %v requires %v in %s, which would not hold",
				id, b.Holder, b.Req.Pkg, fmtRange(b.Req.Range))
		}
	}
	if st.used >= in.Slots {
		return nil
	}
	// Rule 4 (stage 3): with a slot free, no set of upgrades of one deployment that rule 3
	// lets join the plan together may close an open exposure. Open exposures are recomputed
	// from rule 2; one on a package the plan already moves on that deployment cannot be in
	// such a set. Stage 4: an exposure accepted on the plan's day does not count (taken
	// from in.Exposures' AcceptedUntil).
	byPkg := map[Pkg][]*Advisory{}
	for _, a := range in.Advisories {
		byPkg[a.Pkg] = append(byPkg[a.Pkg], a)
	}
	for _, as := range byPkg {
		sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
	}
	for _, id := range ids {
		d := in.Deployments[id]
		if !d.Plannable(in.Day) {
			continue
		}
		for _, pkg := range st.depPkgs(id) {
			if st.has(id, pkg) {
				continue
			}
			running := d.Packages[pkg]
			for _, a := range byPkg[pkg] {
				if !a.Covers(running) || accepted[exp{id, a.ID}] {
					continue
				}
				var closers []Version
				for _, v := range newer(tg[pkg], running) {
					if !a.Covers(v) {
						closers = append(closers, v)
					}
				}
				if len(closers) == 0 {
					continue
				}
				if set, ok := st.findSet(id, pkg, closers, false); ok {
					return fmt.Errorf("%d of %d slots used while %s %s would close %s",
						st.used, in.Slots, id, setKey(set), a.ID)
				}
				if st.undecided {
					return fmt.Errorf("%w on %s %v", ErrUndecided, id, pkg)
				}
			}
		}
	}
	return nil
}

func fmtRange(r Range) string {
	f := func(v *Version) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprint(*v)
	}
	return "[" + f(r.Introduced) + "," + f(r.Fixed) + ")"
}
