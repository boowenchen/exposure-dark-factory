// Package policy chooses the upgrades of a day's patch plan (stage-1 spec §10, §14, the
// stage-3 "Requirements", "Plans" and "A starting policy" sections, and the stage-2 "Plans", "Yanked releases", "Freezes" and "A starting policy" sections).
//
// The policy never parses version text. The service orders each package's versions in its
// ecosystem and hands the policy integer ranks: within one Input and one package, a lower
// rank is an older version and the same version (however written) has the same rank.
//
// Plan is pure and deterministic: the same Input gives the same upgrades. Check is an
// independent rule-3/rule-4 checker (slot-aware) and Baseline is the stage-2 starting
// policy, a legal fallback.
//
// Wiring in the service:
//
//	ups := policy.Plan(in)
//	if err := policy.Check(in, ups); err != nil && !errors.Is(err, policy.ErrUndecided) {
//	        ups = policy.Baseline(in)
//	}
//
// The service's obligations when building an Input:
//  1. For each Pkg, ranks cover every version passed: releases, range bounds and the
//     versions deployments run; consistent within one Input (gaps are allowed).
//  2. Releases lists every release of each Pkg, Yanked true for every yank accepted so far.
//  3. Deployment.Frozen is true iff one of its freezes covers Input.Day (from <= Day <= until).
//  4. Criticality and Windows are those in effect on Input.Day (stage-1 §8 changes).
//  6. Releases also lists yanked releases with their Requires (a yanked release is not a
//     target but still says what it requires).
//  7. Ranks also cover every requirement bound, in the required package's ranks, even for a
//     package with no release yet.
//  8. Advisories carry the ranges and severity of their last amendment up to Input.Day
//     (stage 4) and ExploitedDay as flagged (a flag's `since`, else its day). A withdrawn
//     advisory is left out of Advisories: Check recomputes exposures from Advisories.
//  9. Exposures lists every open exposure, accepted ones too, with AcceptedUntil set as
//     the record's `accepted_until` reads on Input.Day; FixBy follows stage-4 rule 5.
//  5. An Upgrade's Version maps back to the one release with that rank; the plan names it
//     with the text as it was released.
package policy

// Ecosystems in the order of their names.
const (
	Crane = "crane"
	Heron = "heron"
	Plain = "plain"
	Wren  = "wren"
)

// Pkg is a package in its ecosystem.
type Pkg struct{ Ecosystem, Name string }

// Shared reports whether upgrades of the package to one version share one slot (every
// ecosystem but plain).
func (p Pkg) Shared() bool { return p.Ecosystem != Plain }

// Less orders packages by ecosystem name, then package name.
func (p Pkg) Less(q Pkg) bool {
	if p.Ecosystem != q.Ecosystem {
		return p.Ecosystem < q.Ecosystem
	}
	return p.Name < q.Name
}

// Version is a version's rank within its package: older < newer, same version = same rank.
type Version int

// Range is an advisory range; a nil end is open.
type Range struct{ Introduced, Fixed *Version }

// Contains reports whether v lies inside r.
func (r Range) Contains(v Version) bool {
	return (r.Introduced == nil || v >= *r.Introduced) && (r.Fixed == nil || v < *r.Fixed)
}

// Advisory is a published advisory (stage-1 §7) on a package in its ecosystem.
type Advisory struct {
	ID           string
	Pkg          Pkg
	Ranges       []Range
	Severity     int  // 0..100
	Likelihood   int  // 0..1000 per mille
	PublishedDay int  // the advisory's day
	ExploitedDay *int // nil until flagged
}

// Covers reports whether v lies inside any of the advisory's ranges (rule 2).
func (a *Advisory) Covers(v Version) bool {
	for _, r := range a.Ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

// Deployment is a deployment as of the plan's day.
type Deployment struct {
	ID          string
	Criticality int     // 1..5, as of the plan's day
	Windows     [7]bool // Windows[d%7], as of the plan's day
	Frozen      bool    // a freeze covers the plan's day
	Packages    map[Pkg]Version
}

// Plannable reports whether a plan on day may upgrade the deployment.
func (d *Deployment) Plannable(day int) bool { return d.Windows[day%7] && !d.Frozen }

// Exposure is one open exposure (stage-1 §9).
type Exposure struct {
	DeploymentID string
	AdvisoryID   string
	OpenedDay    int
	FixBy        int
	// AcceptedUntil (stage 4, "Accepted risk") is the highest `until` among the acceptances
	// of the exposure's deployment and advisory that cover Input.Day (from <= Day <= until),
	// or nil when none does.
	AcceptedUntil *int
}

// Accepted reports whether the exposure is accepted on day: its weight is then 0, it is
// not on the starting policy's list and rule 4 does not count it.
func (e *Exposure) Accepted(day int) bool { return e.AcceptedUntil != nil && *e.AcceptedUntil >= day }

// Release is one release of a package.
type Release struct {
	Version  Version
	Yanked   bool
	Requires []Requirement // what this release requires (stage 3); nil: nothing
}

// Input is everything a plan may use. Plan, Baseline and Check never modify it.
type Input struct {
	Day         int
	Slots       int
	Deployments map[string]*Deployment
	Advisories  map[string]*Advisory
	Releases    map[Pkg][]Release // every release, any order
	Exposures   []Exposure        // the open exposures, any order
}

// Upgrade moves a deployment's package to a released version.
type Upgrade struct {
	DeploymentID string
	Pkg          Pkg
	Version      Version
}

type slotKey struct {
	pkg Pkg
	v   Version
}

// SlotsUsed counts the slots ups take: one per plain upgrade, one per (package, version)
// shared by upgrades of any other ecosystem.
func SlotsUsed(ups []Upgrade) int {
	n, shared := 0, map[slotKey]bool{}
	for _, u := range ups {
		if !u.Pkg.Shared() {
			n++
		} else if k := (slotKey{u.Pkg, u.Version}); !shared[k] {
			shared[k] = true
			n++
		}
	}
	return n
}
