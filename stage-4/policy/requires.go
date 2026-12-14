package policy

import "sort"

// Requirement is one entry of a release's `requires` (stage-3 "Requirements"): another
// package of the same ecosystem and a range of its versions, in that package's ranks.
type Requirement struct {
	Pkg   Pkg
	Range Range
}

// reqIndex maps a package and a version rank to what the release of that version requires.
// A version without a release requires nothing. When several releases share a rank (the
// same version written differently) the first listed wins.
type reqIndex map[Pkg]map[Version][]Requirement

func indexRequires(in *Input) reqIndex {
	ri := reqIndex{}
	for pkg, rs := range in.Releases {
		m := map[Version][]Requirement{}
		for _, r := range rs {
			if _, ok := m[r.Version]; !ok {
				m[r.Version] = r.Requires
			}
		}
		ri[pkg] = m
	}
	return ri
}

// Requires returns what the release of p at rank v requires (nil when nothing or unreleased).
func Requires(in *Input, p Pkg, v Version) []Requirement {
	for _, r := range in.Releases[p] {
		if r.Version == v {
			return r.Requires
		}
	}
	return nil
}

// breach is a requirement that does not hold: Holder (at its version) requires Req.
type breach struct {
	Holder Pkg
	Req    Requirement
}

// sortedPkgs returns the deployment's packages in package order.
func sortedPkgs(d *Deployment) []Pkg {
	out := make([]Pkg, 0, len(d.Packages))
	for p := range d.Packages {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// broken returns the first requirement (holders in package order, requirements in release
// order) on or of a moved package that does not hold once every move in moved is carried
// out together on d (stage-3 rule 3). pkgs is d's packages in package order.
func (ri reqIndex) broken(d *Deployment, pkgs []Pkg, moved map[Pkg]Version) (breach, bool) {
	if len(moved) == 0 {
		return breach{}, false
	}
	at := func(p Pkg) (Version, bool) {
		if v, ok := moved[p]; ok {
			return v, true
		}
		v, ok := d.Packages[p]
		return v, ok
	}
	for _, h := range pkgs {
		hv, _ := at(h)
		_, hMoved := moved[h]
		for _, r := range ri[h][hv] {
			if _, dMoved := moved[r.Pkg]; !hMoved && !dMoved {
				continue
			}
			if v, ok := at(r.Pkg); !ok || !r.Range.Contains(v) {
				return breach{h, r}, true
			}
		}
	}
	return breach{}, false
}
