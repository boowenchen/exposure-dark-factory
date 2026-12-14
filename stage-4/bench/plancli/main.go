// Command plancli serves the policy to the bench: one JSON request per stdin line, one JSON
// answer per stdout line. Versions arrive as per-package ranks (the bench orders them).
// Not part of the product.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"exposure/policy"
)

type pkgRank struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Rank      int    `json:"rank"`
}

type deployment struct {
	ID          string    `json:"id"`
	Criticality int       `json:"criticality"`
	Windows     []int     `json:"windows"`
	Frozen      bool      `json:"frozen"`
	Packages    []pkgRank `json:"packages"`
}

type advisory struct {
	ID           string    `json:"advisory_id"`
	Ecosystem    string    `json:"ecosystem"`
	Package      string    `json:"package"`
	Ranges       [][2]*int `json:"ranges"`
	Severity     int       `json:"severity"`
	Likelihood   int       `json:"likelihood"`
	PublishedDay int       `json:"published_day"`
	ExploitedDay *int      `json:"exploited_day"`
}

type release struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Rank      int    `json:"rank"`
	Yanked    bool   `json:"yanked"`
	Requires  []struct {
		Package string  `json:"package"`
		Range   [2]*int `json:"range"`
	} `json:"requires"`
}

type exposure struct {
	DeploymentID  string `json:"deployment_id"`
	AdvisoryID    string `json:"advisory_id"`
	OpenedDay     int    `json:"opened_day"`
	FixBy         int    `json:"fix_by"`
	AcceptedUntil *int   `json:"accepted_until"`
}

type request struct {
	Policy         string       `json:"policy"`
	Day            int          `json:"day"`
	Slots          int          `json:"slots"`
	Deployments    []deployment `json:"deployments"`
	Advisories     []advisory   `json:"advisories"`
	Releases       []release    `json:"releases"`
	Exposures      []exposure   `json:"exposures"`
	ExploitHorizon float64      `json:"exploit_horizon"`
	MinGap         int          `json:"min_gap"`
}

type upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Rank         int    `json:"rank"`
}

type answer struct {
	Upgrades []upgrade `json:"upgrades"`
	Slots    int       `json:"slots_used"`
	Check    *string   `json:"check"`
	Micros   int64     `json:"micros"`
	CheckUs  int64     `json:"check_micros"`
	Budget   bool      `json:"budget_hit"`
	Error    string    `json:"error,omitempty"`
}

func ptr(x *int) *policy.Version {
	if x == nil {
		return nil
	}
	v := policy.Version(*x)
	return &v
}

func build(r *request) *policy.Input {
	in := &policy.Input{Day: r.Day, Slots: r.Slots, Deployments: map[string]*policy.Deployment{},
		Advisories: map[string]*policy.Advisory{}, Releases: map[policy.Pkg][]policy.Release{}}
	for _, d := range r.Deployments {
		pd := &policy.Deployment{ID: d.ID, Criticality: d.Criticality, Frozen: d.Frozen,
			Packages: map[policy.Pkg]policy.Version{}}
		for _, w := range d.Windows {
			pd.Windows[w] = true
		}
		for _, p := range d.Packages {
			pd.Packages[policy.Pkg{Ecosystem: p.Ecosystem, Name: p.Package}] = policy.Version(p.Rank)
		}
		in.Deployments[d.ID] = pd
	}
	for _, a := range r.Advisories {
		pa := &policy.Advisory{ID: a.ID, Pkg: policy.Pkg{Ecosystem: a.Ecosystem, Name: a.Package},
			Severity: a.Severity, Likelihood: a.Likelihood, PublishedDay: a.PublishedDay,
			ExploitedDay: a.ExploitedDay}
		for _, x := range a.Ranges {
			pa.Ranges = append(pa.Ranges, policy.Range{Introduced: ptr(x[0]), Fixed: ptr(x[1])})
		}
		in.Advisories[a.ID] = pa
	}
	for _, x := range r.Releases {
		k := policy.Pkg{Ecosystem: x.Ecosystem, Name: x.Package}
		rel := policy.Release{Version: policy.Version(x.Rank), Yanked: x.Yanked}
		for _, q := range x.Requires {
			rel.Requires = append(rel.Requires, policy.Requirement{
				Pkg:   policy.Pkg{Ecosystem: x.Ecosystem, Name: q.Package},
				Range: policy.Range{Introduced: ptr(q.Range[0]), Fixed: ptr(q.Range[1])}})
		}
		in.Releases[k] = append(in.Releases[k], rel)
	}
	for _, e := range r.Exposures {
		in.Exposures = append(in.Exposures, policy.Exposure(e))
	}
	return in
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<30)
	out := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var r request
		var a answer
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			a.Error = err.Error()
		} else {
			in := build(&r)
			start := time.Now()
			var ups []policy.Upgrade
			switch r.Policy {
			case "baseline":
				ups, a.Budget = policy.BaselineStats(in)
			default:
				p := policy.DefaultParams
				if r.ExploitHorizon > 0 {
					p.ExploitHorizon = r.ExploitHorizon
				}
				if r.MinGap > 0 {
					p.MinGap = r.MinGap
				}
				ups, a.Budget = policy.ChooseStats(in, p)
			}
			a.Micros = time.Since(start).Microseconds()
			start = time.Now()
			err := policy.Check(in, ups)
			a.CheckUs = time.Since(start).Microseconds()
			if err != nil {
				s := err.Error()
				a.Check = &s
			}
			a.Slots = policy.SlotsUsed(ups)
			a.Upgrades = []upgrade{}
			for _, u := range ups {
				a.Upgrades = append(a.Upgrades, upgrade{u.DeploymentID, u.Pkg.Ecosystem, u.Pkg.Name, int(u.Version)})
			}
		}
		if err := enc.Encode(a); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out.Flush()
	}
}
