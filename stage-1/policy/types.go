// Package policy chooses the upgrades of a day's patch plan (spec §10, §14).
//
// The product builds an Input from its state as of the plan's day and calls Plan. Plan is
// pure and deterministic: the same Input gives the same upgrades. Check is an independent
// rule-3/rule-4 checker and Baseline is the spec's §14 starting policy, a legal fallback.
//
// Wiring in the service:
//
//	ups := policy.Plan(in)
//	if policy.Check(in, ups) != nil {
//	        ups = policy.Baseline(in)
//	}
package policy

import (
	"strconv"
	"strings"
)

// Version is MAJOR.MINOR.PATCH (spec §3).
type Version struct{ Major, Minor, Patch uint64 }

// ParseVersion parses a version as spec §3 defines it: three integers of 1 to 9 digits,
// no leading zero except "0" itself, separated by dots, and nothing else.
func ParseVersion(s string) (Version, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	var out [3]uint64
	for i, p := range parts {
		if len(p) == 0 || len(p) > 9 || (len(p) > 1 && p[0] == '0') {
			return Version{}, false
		}
		for _, c := range []byte(p) {
			if c < '0' || c > '9' {
				return Version{}, false
			}
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return Version{}, false
		}
		out[i] = n
	}
	return Version{out[0], out[1], out[2]}, true
}

// String is the canonical text of v; it round-trips with ParseVersion.
func (v Version) String() string {
	return strconv.FormatUint(v.Major, 10) + "." + strconv.FormatUint(v.Minor, 10) + "." +
		strconv.FormatUint(v.Patch, 10)
}

// Less reports whether v is older than w.
func (v Version) Less(w Version) bool {
	if v.Major != w.Major {
		return v.Major < w.Major
	}
	if v.Minor != w.Minor {
		return v.Minor < w.Minor
	}
	return v.Patch < w.Patch
}

// Range is an advisory range (spec §3); a nil end is open.
type Range struct{ Introduced, Fixed *Version }

// Contains reports whether v lies inside r.
func (r Range) Contains(v Version) bool {
	return (r.Introduced == nil || !v.Less(*r.Introduced)) && (r.Fixed == nil || v.Less(*r.Fixed))
}

// Advisory is a published advisory (spec §7).
type Advisory struct {
	ID           string
	Package      string
	Ranges       []Range
	Severity     int  // 0..100
	Likelihood   int  // 0..1000 per mille
	PublishedDay int  // the advisory's day
	ExploitedDay *int // nil until flagged
}

// Covers reports whether v lies inside any of the advisory's ranges (spec §1 rule 2).
func (a *Advisory) Covers(v Version) bool {
	for _, r := range a.Ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

// Deployment is a deployment as of the plan's day: the criticality and windows in effect on
// that day (spec §8 changes) and what its latest scan reported.
type Deployment struct {
	ID          string
	Criticality int     // 1..5
	Windows     [7]bool // Windows[d%7]
	Packages    map[string]Version
}

// Exposure is one open exposure (spec §9).
type Exposure struct {
	DeploymentID string
	AdvisoryID   string
	OpenedDay    int
	FixBy        int
}

// Input is everything a plan may use. Plan, Baseline and Check never modify it.
type Input struct {
	Day         int
	Slots       int
	Deployments map[string]*Deployment
	Advisories  map[string]*Advisory
	Releases    map[string][]Version // package -> released versions, any order
	Exposures   []Exposure           // the open exposures, any order
}

// Upgrade moves a deployment's package to a released version (spec §10).
type Upgrade struct {
	DeploymentID string
	Package      string
	Version      Version
}
