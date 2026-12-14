package policy

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// SearchBudget bounds the nodes one set search may visit. Reaching it is reported as
// "undecided", never as "no set exists".
const SearchBudget = 200000 // findSetRef only

// pstate is a plan being built: its upgrades, the moves per deployment, the shared slots
// taken and the slots used.
type pstate struct {
	in          *Input
	tg          map[Pkg][]Version
	ri          reqIndex
	pkgs        map[string][]Pkg
	moved       map[string]map[Pkg]Version
	shared      map[slotKey]bool
	used        int
	ups         []Upgrade
	undecided   bool // some search hit a limit
	comp        map[string]*dcomp
	sharedCount map[Pkg]int    // shared slots taken per package
	depSharedN  map[string]int // shared slots taken on the packages each deployment runs
	runners     map[Pkg][]string
	nodes       int
	start       time.Time
}

func newState(in *Input) *pstate {
	return &pstate{in: in, tg: targets(in), ri: indexRequires(in), pkgs: map[string][]Pkg{},
		moved: map[string]map[Pkg]Version{}, shared: map[slotKey]bool{}, start: time.Now(),
		sharedCount: map[Pkg]int{}, depSharedN: map[string]int{}}
}

func (s *pstate) depPkgs(id string) []Pkg {
	ps, ok := s.pkgs[id]
	if !ok {
		ps = sortedPkgs(s.in.Deployments[id])
		s.pkgs[id] = ps
	}
	return ps
}

// depShared is the number of shared slots taken on the packages deployment id runs.
func (s *pstate) depShared(id string) int { return s.depSharedN[id] }

func (s *pstate) has(id string, p Pkg) bool {
	_, ok := s.moved[id][p]
	return ok
}

func (s *pstate) isTarget(p Pkg, v Version) bool {
	vs := s.tg[p]
	i := sort.Search(len(vs), func(i int) bool { return vs[i] >= v })
	return i < len(vs) && vs[i] == v
}

// extra is the number of slots set adds to the plan.
func (s *pstate) extra(set map[Pkg]Version) int {
	n := 0
	var local map[slotKey]bool
	for p, v := range set {
		if !p.Shared() {
			n++
			continue
		}
		k := slotKey{p, v}
		if s.shared[k] || local[k] {
			continue
		}
		if local == nil {
			local = map[slotKey]bool{}
		}
		local[k] = true
		n++
	}
	return n
}

func (s *pstate) union(id string, set map[Pkg]Version) map[Pkg]Version {
	all := make(map[Pkg]Version, len(s.moved[id])+len(set))
	for p, v := range s.moved[id] {
		all[p] = v
	}
	for p, v := range set {
		all[p] = v
	}
	return all
}

// legal reports whether rule 3 lets set (upgrades of deployment id) join the plan together.
func (s *pstate) legal(id string, set map[Pkg]Version) bool {
	d := s.in.Deployments[id]
	if d == nil || !d.Plannable(s.in.Day) {
		return false
	}
	for p, v := range set {
		run, ok := d.Packages[p]
		if !ok || s.has(id, p) || v <= run || !s.isTarget(p, v) {
			return false
		}
	}
	if s.used+s.extra(set) > s.in.Slots {
		return false
	}
	_, bad := s.ri.broken(d, s.depPkgs(id), s.union(id, set))
	return !bad
}

// add puts set (already legal) into the plan, in package order.
func (s *pstate) add(id string, set map[Pkg]Version) {
	s.used += s.extra(set)
	if s.moved[id] == nil {
		s.moved[id] = map[Pkg]Version{}
	}
	keys := make([]Pkg, 0, len(set))
	for p := range set {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	for _, p := range keys {
		v := set[p]
		s.moved[id][p] = v
		if p.Shared() && !s.shared[slotKey{p, v}] {
			s.shared[slotKey{p, v}] = true
			s.sharedCount[p]++
			if s.runners == nil {
				s.runners = map[Pkg][]string{}
				for did, dd := range s.in.Deployments {
					for q := range dd.Packages {
						s.runners[q] = append(s.runners[q], did)
					}
				}
			}
			for _, did := range s.runners[p] {
				s.depSharedN[did]++
			}
		}
		s.ups = append(s.ups, Upgrade{id, p, v})
	}
}

func setKey(set map[Pkg]Version) string {
	keys := make([]Pkg, 0, len(set))
	for p := range set {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	var b strings.Builder
	for _, p := range keys {
		b.WriteString(p.Ecosystem)
		b.WriteByte('/')
		b.WriteString(p.Name)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(int(set[p])))
		b.WriteByte(';')
	}
	return b.String()
}

// setLess orders sets of one size: compare their (package, version) pairs in package order,
// element by element; an earlier package, then an older version, is smaller.
func setLess(a, b map[Pkg]Version) bool {
	ka, kb := sortedKeys(a), sortedKeys(b)
	for i := range ka {
		if i >= len(kb) {
			return false
		}
		if ka[i] != kb[i] {
			return ka[i].Less(kb[i])
		}
		if a[ka[i]] != b[kb[i]] {
			return a[ka[i]] < b[kb[i]]
		}
	}
	return len(ka) < len(kb)
}

func sortedKeys(m map[Pkg]Version) []Pkg {
	keys := make([]Pkg, 0, len(m))
	for p := range m {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	return keys
}

// findSetRef is the first, uncompiled set search, kept as the reference the compiled
// findSet is tested against. It looks for a set of upgrades of deployment id that rule 3 lets join the plan
// together and that moves pkg to one of closers. With minimal, the set has the fewest
// upgrades, ties broken by setLess; otherwise any set. ok=false with s.undecided set means
// the search budget ran out.
//
// Exactness: a set that leaves a requirement broken can only be completed by moving the
// required package into the range or the requiring package to another newer release; the
// search branches on exactly those choices for the first broken requirement, and slots only
// grow as a set grows. Every legal set therefore contains a legal set the search reaches,
// and a minimal legal set is reached itself.
func (s *pstate) findSetRef(id string, pkg Pkg, closers []Version, minimal bool) (map[Pkg]Version, bool) {
	d := s.in.Deployments[id]
	if d == nil || !d.Plannable(s.in.Day) || s.has(id, pkg) {
		return nil, false
	}
	if _, ok := d.Packages[pkg]; !ok {
		return nil, false
	}
	pkgs := s.depPkgs(id)
	free := s.in.Slots - s.used
	budget := SearchBudget
	options := func(p Pkg, chosen map[Pkg]Version, r *Range) []Version {
		run, ok := d.Packages[p]
		if !ok || s.has(id, p) {
			return nil
		}
		if _, in := chosen[p]; in {
			return nil
		}
		var out []Version
		for _, v := range newer(s.tg[p], run) {
			if r == nil || r.Contains(v) {
				out = append(out, v)
			}
		}
		return out
	}
	var roots []Version
	for _, v := range closers {
		if s.isTarget(pkg, v) && v > d.Packages[pkg] {
			roots = append(roots, v)
		}
	}
	limit := len(pkgs) - len(s.moved[id])
	var best map[Pkg]Version
	anyOK := true
	var dfs func(chosen map[Pkg]Version, k int, seen map[string]bool) bool // true: stop
	dfs = func(chosen map[Pkg]Version, k int, seen map[string]bool) bool {
		if budget <= 0 {
			s.undecided = true
			return true
		}
		budget--
		key := setKey(chosen)
		if seen[key] {
			return false
		}
		seen[key] = true
		if s.extra(chosen) > free {
			return false
		}
		b, bad := s.ri.broken(d, pkgs, s.union(id, chosen))
		if !bad {
			if anyOK {
				best = copySet(chosen)
				return true
			}
			if len(chosen) == k && (best == nil || setLess(chosen, best)) {
				best = copySet(chosen)
			}
			return false
		}
		if len(chosen) >= k {
			return false
		}
		r := b.Req.Range
		try := func(p Pkg, vs []Version) bool {
			for _, v := range vs {
				chosen[p] = v
				stop := dfs(chosen, k, seen)
				delete(chosen, p)
				if stop {
					return true
				}
			}
			return false
		}
		if try(b.Req.Pkg, options(b.Req.Pkg, chosen, &r)) {
			return true
		}
		return try(b.Holder, options(b.Holder, chosen, nil))
	}
	run := func(k int) bool {
		seen := map[string]bool{}
		for _, v := range roots {
			if dfs(map[Pkg]Version{pkg: v}, k, seen) {
				return true
			}
		}
		return false
	}
	if !minimal {
		run(limit)
		return best, best != nil
	}
	// First learn whether any set exists, then deepen to the fewest upgrades.
	if run(limit); best == nil {
		return nil, false
	}
	best, anyOK = nil, false
	for k := 1; k <= limit; k++ {
		if run(k) { // budget ran out
			return nil, false
		}
		if best != nil {
			return best, true
		}
	}
	return nil, false
}

func copySet(m map[Pkg]Version) map[Pkg]Version {
	out := make(map[Pkg]Version, len(m))
	for p, v := range m {
		out[p] = v
	}
	return out
}
