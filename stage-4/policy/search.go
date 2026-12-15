package policy

import "sort"

// Search limits. A plan's set searches share PlanNodes nodes; one search may visit at most
// SearchNodes. A search cut by a limit is "undecided" (s.undecided), never "no set exists".
// Compiling a deployment and setting a search up are charged to PlanNodes too (one node per
// candidate value or package), so the limit bounds a plan's whole search work. Only node
// counts cut a search, never wall-clock time, so Plan, Baseline and Check give the
// same answer for the same Input however loaded the machine is (stage 4: a 150 ms
// wall-clock guard made results depend on load).
const (
	SearchNodes = 5000
	PlanNodes   = 80000
)

// lreq is a requirement inside one deployment: q is the local index of the required
// package (-1: the deployment does not run it).
type lreq struct {
	q int
	r Range
}

// dcomp is a deployment compiled for set searches against the plan as it stands.
type dcomp struct {
	pk     []Pkg
	pos    map[Pkg]int
	fixed  []bool      // moved by the plan already
	vers   [][]Version // [0]: running (or the plan's version when fixed); then candidates
	req    [][][]lreq  // req[i][k]: what package i at vers[i][k] requires
	viable [][]bool    // viable[i][k] (k >= 1): may be part of some rule-3-legal set
	users  [][]int     // users[i]: packages with some requirement on i, at some value
	stamp  int         // len(s.moved[id]) when compiled
}

func (s *pstate) compile(id string) *dcomp {
	if c, ok := s.comp[id]; ok && c.stamp == len(s.moved[id]) {
		return c
	}
	d := s.in.Deployments[id]
	pk := s.depPkgs(id)
	n := len(pk)
	c := &dcomp{pk: pk, pos: make(map[Pkg]int, n), fixed: make([]bool, n),
		vers: make([][]Version, n), req: make([][][]lreq, n), viable: make([][]bool, n),
		users: make([][]int, n), stamp: len(s.moved[id])}
	for i, p := range pk {
		c.pos[p] = i
	}
	for i, p := range pk {
		run := d.Packages[p]
		if v, ok := s.moved[id][p]; ok {
			c.fixed[i] = true
			c.vers[i] = []Version{v}
		} else {
			c.vers[i] = append([]Version{run}, newer(s.tg[p], run)...)
		}
		c.req[i] = make([][]lreq, len(c.vers[i]))
		c.viable[i] = make([]bool, len(c.vers[i]))
		seen := map[int]bool{}
		for k, v := range c.vers[i] {
			c.viable[i][k] = k >= 1
			for _, r := range s.ri[p][v] {
				q, ok := c.pos[r.Pkg]
				if !ok {
					q = -1
				}
				c.req[i][k] = append(c.req[i][k], lreq{q, r.Range})
				if q >= 0 && !seen[q] {
					seen[q] = true
					c.users[q] = append(c.users[q], i)
				}
			}
		}
	}
	c.filter()
	for i := range c.vers { // compiling is search work too: charge it to the plan's nodes
		s.nodes += len(c.vers[i])
	}
	if s.comp == nil {
		s.comp = map[string]*dcomp{}
	}
	s.comp[id] = c
	return c
}

// on returns what package h at value index k requires of package i (nil, false: nothing).
func (c *dcomp) on(h, k, i int) (Range, bool) {
	for _, r := range c.req[h][k] {
		if r.q == i {
			return r.r, true
		}
	}
	return Range{}, false
}

// filter removes candidate values that no rule-3-legal set can contain: a value whose
// release requires a package the deployment does not run, or a range that neither the
// package's fixed or running version nor any viable candidate meets; or a value that some
// other package's every possible value (fixed, running, or viable candidate) refuses.
func (c *dcomp) filter() {
	for changed := true; changed; {
		changed = false
		for i := range c.vers {
			for k := 1; k < len(c.vers[i]); k++ {
				if c.viable[i][k] && !c.supported(i, k) {
					c.viable[i][k] = false
					changed = true
				}
			}
		}
	}
}

func (c *dcomp) supported(i, k int) bool {
	for _, r := range c.req[i][k] {
		if r.q < 0 {
			return false
		}
		if !c.meets(r.q, r.r) {
			return false
		}
	}
	v := c.vers[i][k]
	for _, h := range c.users[i] {
		ok := false
		for kh := range c.vers[h] {
			if kh >= 1 && !c.viable[h][kh] {
				continue
			}
			if r, has := c.on(h, kh, i); !has || r.Contains(v) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// meets reports whether package q can be at a version inside r: its fixed or running
// version, or a viable candidate.
func (c *dcomp) meets(q int, r Range) bool {
	for k, v := range c.vers[q] {
		if (k == 0 || c.viable[q][k]) && r.Contains(v) {
			return true
		}
	}
	return false
}

// search state over a compiled deployment: a[i] is the value index of package i (0 keeps
// it); chosen marks the packages the set moves.
type searcher struct {
	s       *pstate
	c       *dcomp
	a       []int
	chosen  []bool
	n       int // packages chosen
	cost    [][]uint8
	free    int
	spent   int
	nodes   int
	cut     bool
	seen    map[string]bool
	k       int
	anyOK   bool
	best    []int
	bestLen int
	keybuf  []byte
}

func (x *searcher) moved(i int) bool { return x.c.fixed[i] || x.chosen[i] }

// broken returns the first requirement on or of a moved package that does not hold.
func (x *searcher) broken() (h int, r lreq, bad bool) {
	c := x.c
	for h := range c.vers {
		for _, r := range c.req[h][x.a[h]] {
			if r.q < 0 {
				if x.moved(h) {
					return h, r, true
				}
				continue
			}
			if !x.moved(h) && !x.moved(r.q) {
				continue
			}
			if !r.r.Contains(c.vers[r.q][x.a[r.q]]) {
				return h, r, true
			}
		}
	}
	return 0, lreq{}, false
}

func (x *searcher) key() string {
	x.keybuf = x.keybuf[:0]
	for i, k := range x.a {
		if x.chosen[i] {
			x.keybuf = append(x.keybuf, byte(i), byte(k), byte(k>>8))
		}
	}
	return string(x.keybuf)
}

func (x *searcher) stop() bool {
	if x.cut {
		return true
	}
	x.nodes++
	x.s.nodes++
	if x.nodes > SearchNodes || x.s.nodes > PlanNodes {
		x.cut = true
		x.s.undecided = true
		return true
	}
	return false
}

// dfs extends the current set; it returns true to stop the whole search.
func (x *searcher) dfs() bool {
	if x.stop() {
		return true
	}
	if x.spent > x.free {
		return false
	}
	key := x.key()
	if x.seen[key] {
		return false
	}
	x.seen[key] = true
	h, r, bad := x.broken()
	if !bad {
		if x.anyOK {
			x.best = append(x.best[:0], x.a...)
			x.bestLen = x.n
			return true
		}
		if x.n == x.k && (x.best == nil || x.less()) {
			x.best = append(x.best[:0], x.a...)
			x.bestLen = x.n
		}
		return false
	}
	if x.n >= x.k {
		return false
	}
	try := func(i int, ok func(v Version) bool) bool {
		if i < 0 || x.moved(i) {
			return false
		}
		for k := 1; k < len(x.c.vers[i]); k++ {
			if !x.c.viable[i][k] || (ok != nil && !ok(x.c.vers[i][k])) {
				continue
			}
			x.a[i], x.chosen[i] = k, true
			x.n++
			x.spent += int(x.cost[i][k])
			stop := x.dfs()
			x.spent -= int(x.cost[i][k])
			x.n--
			x.a[i], x.chosen[i] = 0, false
			if stop {
				return true
			}
		}
		return false
	}
	if try(r.q, r.r.Contains) {
		return true
	}
	return try(h, nil)
}

// less compares the current set with best (same size): (package, version) pairs in package
// order, an earlier package then an older version first (setLess).
func (x *searcher) less() bool {
	ia, ib := 0, 0
	n := len(x.a)
	for {
		for ia < n && !x.chosen[ia] {
			ia++
		}
		for ib < n && (x.best[ib] == 0 || x.c.fixed[ib]) {
			ib++
		}
		if ia >= n || ib >= n {
			return ia >= n && ib < n
		}
		if ia != ib {
			return ia < ib
		}
		if x.a[ia] != x.best[ib] {
			return x.a[ia] < x.best[ib]
		}
		ia++
		ib++
	}
}

// findSet looks for a set of upgrades of deployment id that rule 3 lets join the plan
// together and that moves pkg to one of closers. With minimal, the set has the fewest
// upgrades, ties broken by setLess; otherwise any set. ok=false with s.undecided set means
// a search limit cut it.
//
// Exactness: values filtered out by dcomp.filter cannot be in any legal set. A set that
// leaves a requirement broken can only be completed by moving the required package into the
// range or the requiring package to another newer release; the search branches on exactly
// those choices for the first broken requirement, and slots only grow as a set grows. Every
// legal set therefore contains a legal set the search reaches, and a minimal legal set is
// reached itself.
func (s *pstate) findSet(id string, pkg Pkg, closers []Version, minimal bool) (map[Pkg]Version, bool) {
	d := s.in.Deployments[id]
	if d == nil || !d.Plannable(s.in.Day) || s.has(id, pkg) {
		return nil, false
	}
	if _, ok := d.Packages[pkg]; !ok {
		return nil, false
	}
	if s.nodes >= PlanNodes {
		s.undecided = true
		return nil, false
	}
	c := s.compile(id)
	s.nodes += len(c.pk) // and so is setting a search up
	root := c.pos[pkg]
	var roots []int
	for _, v := range closers {
		k := sort.Search(len(c.vers[root]), func(k int) bool { return k >= 1 && c.vers[root][k] >= v })
		if k < len(c.vers[root]) && c.vers[root][k] == v && c.viable[root][k] {
			roots = append(roots, k)
		}
	}
	if len(roots) == 0 {
		return nil, false
	}
	n := len(c.pk)
	x := &searcher{s: s, c: c, a: make([]int, n), chosen: make([]bool, n),
		free: s.in.Slots - s.used, cost: make([][]uint8, n)}
	for i := range c.vers {
		x.cost[i] = make([]uint8, len(c.vers[i]))
		if c.fixed[i] {
			continue
		}
		for k := 1; k < len(c.vers[i]); k++ {
			p := c.pk[i]
			if !p.Shared() || !s.shared[slotKey{p, c.vers[i][k]}] {
				x.cost[i][k] = 1
			}
		}
	}
	run := func(k int) {
		x.seen, x.k = map[string]bool{}, k
		for _, r := range roots {
			x.a[root], x.chosen[root], x.n, x.spent = r, true, 1, int(x.cost[root][r])
			stop := x.dfs()
			x.a[root], x.chosen[root], x.n, x.spent = 0, false, 0, 0
			if stop {
				return
			}
		}
	}
	limit := 0
	for i := range c.vers {
		if !c.fixed[i] {
			limit++
		}
	}
	x.anyOK = true
	if run(limit); x.best == nil || x.cut {
		return nil, false
	}
	if minimal && x.bestLen > 1 {
		x.anyOK, x.best = false, nil
		for k := 1; k <= limit; k++ {
			if run(k); x.cut {
				return nil, false
			}
			if x.best != nil {
				break
			}
		}
	}
	if x.best == nil {
		return nil, false
	}
	set := map[Pkg]Version{}
	for i, k := range x.best {
		if k > 0 && !c.fixed[i] {
			set[c.pk[i]] = c.vers[i][k]
		}
	}
	return set, true
}

// legalOne reports whether rule 3 lets one upgrade of deployment id join the plan. Only
// requirements of p at v, and requirements on p, can break; the rest of the deployment's
// state already passed rule 3.
func (s *pstate) legalOne(id string, p Pkg, v Version) bool {
	d := s.in.Deployments[id]
	if d == nil || !d.Plannable(s.in.Day) || s.has(id, p) {
		return false
	}
	run, ok := d.Packages[p]
	if !ok || v <= run || !s.isTarget(p, v) {
		return false
	}
	if (!p.Shared() || !s.shared[slotKey{p, v}]) && s.used >= s.in.Slots {
		return false
	}
	moved := s.moved[id]
	at := func(q Pkg) (Version, bool) {
		if w, ok := moved[q]; ok {
			return w, true
		}
		w, ok := d.Packages[q]
		return w, ok
	}
	for _, r := range s.ri[p][v] {
		w, ok := at(r.Pkg)
		if !ok || !r.Range.Contains(w) {
			return false
		}
	}
	for _, h := range s.depPkgs(id) {
		if h == p {
			continue
		}
		hv, _ := at(h)
		for _, r := range s.ri[h][hv] {
			if r.Pkg == p && !r.Range.Contains(v) {
				return false
			}
		}
	}
	return true
}
