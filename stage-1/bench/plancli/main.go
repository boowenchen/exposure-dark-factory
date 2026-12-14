// Command plancli serves the policy to the bench: one JSON request per stdin line, one JSON
// answer per stdout line. Not part of the product.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"exposure/policy"
)

type deployment struct {
	ID          string            `json:"id"`
	Criticality int               `json:"criticality"`
	Windows     []int             `json:"windows"`
	Packages    map[string]string `json:"packages"`
}

type rng struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

type advisory struct {
	ID           string `json:"advisory_id"`
	Package      string `json:"package"`
	Ranges       []rng  `json:"ranges"`
	Severity     int    `json:"severity"`
	Likelihood   int    `json:"likelihood"`
	PublishedDay int    `json:"published_day"`
	ExploitedDay *int   `json:"exploited_day"`
}

type exposure struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	OpenedDay    int    `json:"opened_day"`
	FixBy        int    `json:"fix_by"`
}

type request struct {
	Policy         string              `json:"policy"`
	Day            int                 `json:"day"`
	Slots          int                 `json:"slots"`
	Deployments    []deployment        `json:"deployments"`
	Advisories     []advisory          `json:"advisories"`
	Releases       map[string][]string `json:"releases"`
	Exposures      []exposure          `json:"exposures"`
	ExploitHorizon float64             `json:"exploit_horizon"`
	MinGap         int                 `json:"min_gap"`
}

type upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type answer struct {
	Upgrades []upgrade `json:"upgrades"`
	Check    *string   `json:"check"`
	Micros   int64     `json:"micros"`
	Error    string    `json:"error,omitempty"`
}

func must(s string) policy.Version {
	v, ok := policy.ParseVersion(s)
	if !ok {
		panic("bad version " + s)
	}
	return v
}

func ptr(s *string) *policy.Version {
	if s == nil {
		return nil
	}
	v := must(*s)
	return &v
}

func build(r *request) *policy.Input {
	in := &policy.Input{Day: r.Day, Slots: r.Slots, Deployments: map[string]*policy.Deployment{},
		Advisories: map[string]*policy.Advisory{}, Releases: map[string][]policy.Version{}}
	for _, d := range r.Deployments {
		pd := &policy.Deployment{ID: d.ID, Criticality: d.Criticality,
			Packages: map[string]policy.Version{}}
		for _, w := range d.Windows {
			pd.Windows[w] = true
		}
		for p, v := range d.Packages {
			pd.Packages[p] = must(v)
		}
		in.Deployments[d.ID] = pd
	}
	for _, a := range r.Advisories {
		pa := &policy.Advisory{ID: a.ID, Package: a.Package, Severity: a.Severity,
			Likelihood: a.Likelihood, PublishedDay: a.PublishedDay, ExploitedDay: a.ExploitedDay}
		for _, x := range a.Ranges {
			pa.Ranges = append(pa.Ranges, policy.Range{Introduced: ptr(x.Introduced), Fixed: ptr(x.Fixed)})
		}
		in.Advisories[a.ID] = pa
	}
	for p, vs := range r.Releases {
		for _, v := range vs {
			in.Releases[p] = append(in.Releases[p], must(v))
		}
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
				ups = policy.Baseline(in)
			default:
				p := policy.DefaultParams
				if r.ExploitHorizon > 0 {
					p.ExploitHorizon = r.ExploitHorizon
				}
				if r.MinGap > 0 {
					p.MinGap = r.MinGap
				}
				ups = policy.Choose(in, p)
			}
			a.Micros = time.Since(start).Microseconds()
			if err := policy.Check(in, ups); err != nil {
				s := err.Error()
				a.Check = &s
			}
			a.Upgrades = []upgrade{}
			for _, u := range ups {
				a.Upgrades = append(a.Upgrades, upgrade{u.DeploymentID, u.Package, u.Version.String()})
			}
		}
		if err := enc.Encode(a); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out.Flush()
	}
}
